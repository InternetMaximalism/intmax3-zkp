//! CLI companion for the browser wallet: runs the CO-SIGNING members so a full in-channel send can
//! complete end-to-end. Regev channel model, E-1 STARK at Production level.
//!
//! DELEGATE DEMO LAYOUT: slots 0,1,2 = three CLI-controlled CO-SIGNING MEMBERS; slot 3 = the
//! browser, a send-only DELEGATE (it has a balance + sends with its own BabyBear A11 hash-sig, but
//! does NOT co-sign channel state — the N-of-N is the three members). So `init` produces a
//! FULLY-SIGNED genesis (the 3 members sign; the delegate does not), and the browser imports it
//! directly.
//!
//! State (`cli_state.json` in the cwd) stores only reproducible seeds + the public snapshot; the
//! controlled members' keys and their genesis balance witnesses are regenerated deterministically
//! each run (so nothing unserializable is persisted). Each CLI member sends at most once from its
//! fresh genesis balance, so no post-send witness ever needs reconstructing.
//!
//! Commands:
//!   init <browser_delegate_contribution.json> <out_signed_snapshot.json>
//!   add-genesis-sig <browser_member_sig.json> <out_snapshot.json>   (legacy member-mode; unused by
//! the delegate demo)   send <from_slot> <to_slot> <amount> <out_payload.json>
//!   cosign <payload_or_state.json> <out_state.json>
//!   finalize <fully_signed_state.json>
//!   balance

use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, OpenOptions},
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Stdio, exit},
};

#[path = "channel_member/backing.rs"]
mod backing;
#[path = "channel_member/burn_recovery.rs"]
mod burn_recovery;
#[path = "channel_member/channel_setup.rs"]
mod channel_setup;
#[path = "channel_member/claim.rs"]
mod claim;
#[path = "channel_member/close.rs"]
mod close;
#[path = "channel_member/config.rs"]
mod config;
#[path = "channel_member/contracts_dir.rs"]
mod contracts_dir;
#[path = "channel_member/cosign.rs"]
mod cosign;
#[path = "channel_member/credit_capacity.rs"]
mod credit_capacity;
#[cfg(test)]
#[path = "channel_member/credit_source_evidence_tests.rs"]
mod credit_source_evidence_tests;
#[path = "channel_member/deposit_capacity.rs"]
mod deposit_capacity;
#[path = "channel_member/deposit_recovery.rs"]
mod deposit_recovery;
#[path = "channel_member/exit_kit.rs"]
mod exit_kit;
#[path = "channel_member/falcon_cache.rs"]
mod falcon_cache;
#[path = "channel_member/full_withdrawal.rs"]
mod full_withdrawal;
#[path = "channel_member/inter_credit.rs"]
mod inter_credit;
#[path = "channel_member/inter_transfer.rs"]
mod inter_transfer;
#[path = "channel_member/inter_transfer_recovery_codec.rs"]
mod inter_transfer_recovery_codec;
#[path = "channel_member/keys.rs"]
mod keys;
#[path = "channel_member/l1_deposit.rs"]
mod l1_deposit;
#[path = "channel_member/l1_signer.rs"]
mod l1_signer;
#[path = "channel_member/l1_toolkit.rs"]
mod l1_toolkit;
#[path = "channel_member/partial_withdrawal.rs"]
mod partial_withdrawal;
#[path = "channel_member/send_receipts.rs"]
mod send_receipts;
#[path = "channel_member/settlement_binding.rs"]
mod settlement_binding;
#[path = "channel_member/settlement_deploy.rs"]
mod settlement_deploy;
#[path = "channel_member/signing_ledger.rs"]
mod signing_ledger;
#[path = "channel_member/state.rs"]
mod state;
#[path = "channel_member/state_io.rs"]
mod state_io;

#[cfg(unix)]
use std::os::{
    fd::AsRawFd as _,
    unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
};

use intmax3_zkp::{
    block_producer::ProductionDepositRequest,
    channel_credit_safety::{ChannelCreditBounds, OwnedPlaintexts},
    circuits::{
        balance::{
            balance_processor::BalanceProcessor,
            common::recipient::calculate_recipient_from_user_id, spend_circuit::SpendCircuit,
        },
        channel::{
            cancel_close_pis::{CANCEL_CLOSE_PUBLIC_INPUTS_LEN, CancelClosePublicInputs},
            close_pis::{CHANNEL_CLOSE_PUBLIC_INPUTS_LEN, ChannelClosePublicInputs},
            post_close_claim_pis::{
                POST_CLOSE_CLAIM_PUBLIC_INPUTS_LEN, PostCloseClaimPublicInputs,
            },
            state_update_verifier::verify_regev_pk_root,
            withdrawal_claim_pis::{
                WITHDRAWAL_CLAIM_PUBLIC_INPUTS_LEN, WithdrawalClaimPublicInputs,
            },
        },
        witness::{
            balance_witness_generator::{BalanceWitnessGenerator, ReceiveDepositData},
            block_witness_generator::{
                BlockWitnessGenerator, BlockWitnessGeneratorHandle, ChannelMemberKeys,
                TEST_ACTIVE_MEMBERS, test_recipient_for,
            },
        },
    },
    common::{
        balance_state::{BalanceState, tx_leaf_hash},
        channel::{
            ChannelFund, ChannelRecord, ChannelState, CloseIntent, CloseWithdrawal,
            MemberSignature, burn_descriptor, close_member_set_commitment, token_funds_digest,
        },
        channel_id::ChannelId,
        deposit::Deposit,
        private_state::FullPrivateState,
        salt::Salt,
        u63::U63,
        withdrawal::Withdrawal,
    },
    constants::{MAX_CHANNEL_MEMBERS, MAX_SIG_CLUSTER, TOKEN_UNIT},
    ethereum_types::{
        address::Address, bytes32::Bytes32, u32limb_trait::U32LimbTrait as _, u256::U256,
    },
    proof_da::{
        DecodedBlobTransaction, ValidatedBlobSidecars, submitted_id_from_receipt,
        validate_decoded_blob_transaction,
    },
    public_close_prover::{
        CloseHeadAuthenticationChoice, MAX_BALANCE_VERIFIER_DATA_BYTES,
        MAX_PUBLIC_BACKING_ENVELOPE_BYTES, PostedHeadObservation, PublicCloseExpectations,
        choose_close_head_authentication, parse_public_close_backing_envelope,
        verify_public_backing, verify_public_backing_proposed,
    },
    regev::{RegevCiphertext, RegevPk, RegevSecurityLevel, encrypt_amount},
    utils::{
        conversion::ToU64 as _,
        serialize::{deserialize_verifier_data, serialize_verifier_data},
    },
    wallet_core::{
        BatchTxApply, BuiltInterChannelCredit, BuiltSend, CancelCloseProver,
        ChannelBalanceAttestation, ChannelSnapshot, ChannelWithdrawalParams, CloseProver,
        Erc20LaneParams, FalconAggregateProofArtifact, FalconProverContext,
        InterChannelDebitPayload, InterChannelTransferDescriptor, LateRecipientBindingProver,
        LateRecipientHead, MemberInfo, MemberKeys, PostCloseClaimProver, RefreshPayload,
        SendPayload, SignedChannelHead, SlimSendPayload, WithdrawalClaimProver,
        active_slot_of_regev_key, add_signature, assemble_genesis_state_backed,
        build_batch_next_state, build_channel_withdrawal, build_inter_channel_credit,
        build_l1_deposit_import, build_record, build_refresh, build_send_token_decrypted,
        build_token_register, burn_withdrawal_leaf, decrypt_balance_token,
        default_settled_tx_accumulator, inter_channel_base_transfer, inter_channel_tx_v2,
        regev_pks_array, resolve_local_token_slot, select_late_recipient_head, sign_state,
        sign_state_if_backed, verify_all_signatures, verify_base_nonce_available,
        verify_inter_channel_credit_transition, verify_inter_channel_descriptor_matches_debit,
        verify_inter_channel_send_transition_with_lookup, verify_l1_deposit_import_transition,
        verify_refresh_transition, verify_send_transition, verify_send_transition_as_recipient,
        verify_slim_send_tx, verify_slim_send_tx_as_recipient, verify_snapshot, verify_state_sig,
        verify_token_register_state_transition,
    },
};
use plonky2::{
    field::goldilocks_field::GoldilocksField,
    plonk::{
        circuit_data::VerifierCircuitData, config::PoseidonGoldilocksConfig,
        proof::ProofWithPublicInputs,
    },
};
use plonky2_mle::fixture_v2::MleVerifierV2ConfigFixture;
use rand010::{SeedableRng, rngs::StdRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

// Exit-kit anchor (hunt-2 T1-4 / T1-5 / T1-6). Kept as its own `use` so the list above stays
// untouched.
use intmax3_zkp::{
    block_producer_service::{ReplayedJournal, replay_journal_read_only},
    wallet_core::{
        CreditSourceL1Finality, CreditSourceUnfinalizedSubmission, CreditSourceValidityProof,
        CreditSourceValidityPublicInputs, ExitKitAnchor, ExitKitL1View, anchor_exit_kit_root,
        verify_debit_exit_kit_funding, verify_inter_channel_credit_source_evidence,
        verify_inter_channel_credit_source_final,
    },
};

// Base-layer proof config (matches `BalanceProcessor` / `wallet_core`).

pub(crate) use backing::*;
pub(crate) use channel_setup::*;
pub(crate) use claim::*;
pub(crate) use close::*;
pub(crate) use config::*;
pub(crate) use contracts_dir::*;
pub(crate) use cosign::*;
pub(crate) use credit_capacity::*;
pub(crate) use exit_kit::*;
pub(crate) use falcon_cache::*;
pub(crate) use full_withdrawal::*;
pub(crate) use inter_transfer::*;
pub(crate) use keys::*;
pub(crate) use l1_deposit::*;
pub(crate) use l1_signer::*;
pub(crate) use l1_toolkit::*;
pub(crate) use partial_withdrawal::*;
pub(crate) use settlement_binding::*;
pub(crate) use settlement_deploy::*;
pub(crate) use signing_ledger::*;
pub(crate) use state::*;
pub(crate) use state_io::*;

/// hunt-2 T1-7 regression: the deployment-bound derivation, its versioning and the reuse guard.
#[cfg(test)]
#[path = "channel_member/key_derivation_tests.rs"]
mod key_derivation_tests;

/// `inflate-debit <slim_debit.json> <out_full_debit.json>`: rebuild the full inter-channel debit
/// payload a delegate's slim debit stands for, against this channel's committed head. The relay
/// runs it once at its boundary so the producer and recovery paths keep handling full payloads;
/// the full payload never leaves the host.
fn cmd_inflate_debit(args: &[String]) {
    let usage = "inflate-debit <slim_debit.json> <out_full_debit.json>";
    let in_path = args.get(1).unwrap_or_else(|| die(usage));
    let out_path = args.get(2).unwrap_or_else(|| die(usage));
    let state = load_state();
    let full = read_debit_payload(in_path, &state.snapshot);
    write_json(out_path, &full);
}

/// `slot-view <out.json> [--snapshot <file>] (--slots <s>[,<s>...] | --pk-g <0x..>)`: write the
/// signed head's view for each slot as `{ "<slot>": SlotView }`. This is all a delegate is
/// served; it never receives the full snapshot.
fn cmd_slot_view(args: &[String]) {
    let usage = "slot-view <out.json> [--snapshot <file>] (--slots <s>[,<s>...] | --pk-g <0x..>)";
    let out_path = args.get(1).unwrap_or_else(|| die(usage));
    let snapshot = view_source_snapshot(args);
    let slots: Vec<u32> = if let Some(pk_g) = flag_value(args, "--pk-g") {
        let pk_g = Bytes32::from_hex(pk_g).unwrap_or_else(|e| die(format!("--pk-g: {e}")));
        let slot = snapshot
            .members
            .iter()
            .find(|m| m.pk_g == pk_g)
            .map(|m| m.slot)
            .unwrap_or_else(|| die("slot-view: no participant has that pk_g"));
        vec![slot]
    } else {
        flag_value(args, "--slots")
            .unwrap_or_else(|| die(usage))
            .split(',')
            .map(|t| {
                t.trim()
                    .parse::<u32>()
                    .unwrap_or_else(|e| die(format!("slot {t}: {e}")))
            })
            .collect()
    };
    let mut views = serde_json::Map::new();
    for slot in slots {
        let view = intmax3_zkp::slot_view::SlotView::from_snapshot(&snapshot, slot)
            .unwrap_or_else(|e| die(format!("slot-view {slot}: {e}")));
        views.insert(
            slot.to_string(),
            serde_json::to_value(view).unwrap_or_else(|e| die(format!("slot-view: {e}"))),
        );
    }
    write_json(out_path, &serde_json::Value::Object(views));
}

/// `member-info <out.json> [--snapshot <file>] --slot <s>`: the public participant record of one
/// slot (`{slot, pkG, pkB, regevPk}`) — what a sender needs to address a recipient without holding
/// the member list.
fn cmd_member_info(args: &[String]) {
    let usage = "member-info <out.json> [--snapshot <file>] --slot <s>";
    let out_path = args.get(1).unwrap_or_else(|| die(usage));
    let slot: u32 = flag_value(args, "--slot")
        .unwrap_or_else(|| die(usage))
        .parse()
        .unwrap_or_else(|e| die(format!("--slot: {e}")));
    let snapshot = view_source_snapshot(args);
    let member = snapshot
        .members
        .iter()
        .find(|m| m.slot == slot)
        .unwrap_or_else(|| {
            die(format!(
                "member-info: slot {slot} is not an active participant"
            ))
        });
    write_json(out_path, member);
}

/// Re-publish the authoritative private snapshot after a crash between the `cli_state.json` and
/// `channel_snapshot.json` renames. This command never signs or advances state; API recovery runs
/// it under the channel process/route locks before exposing `/snapshot` or `/backing`.
fn cmd_publish_snapshot(args: &[String]) {
    let out_path = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("channel_snapshot.json");
    let state = load_state();
    verify_snapshot(&state.snapshot, None)
        .unwrap_or_else(|error| die(format!("refusing to publish invalid snapshot: {error}")));
    write_json(out_path, &state.snapshot);
    println!(
        "published snapshot {} at state {}",
        state.snapshot.state.digest, state.snapshot.state.balance_state.state_version
    );
}

/// Keyless/read-only projection of the durable ACTIVE settlement authority for the API daemon.
/// This deliberately reuses the exact gate every fund-moving CLI command calls: the convenience
/// `settlement.json` file is not sufficient authority, and on production chains the persisted L1
/// activation checkpoint is revalidated before anything is printed.
fn cmd_verify_settlement_binding(args: &[String]) {
    let manager = args.get(1).unwrap_or_else(|| {
        die("verify-settlement-binding needs <manager> <rpc_url> <rollup> <verifier>")
    });
    let rpc = args.get(2).unwrap_or_else(|| {
        die("verify-settlement-binding needs <manager> <rpc_url> <rollup> <verifier>")
    });
    let rollup = args.get(3).unwrap_or_else(|| {
        die("verify-settlement-binding needs <manager> <rpc_url> <rollup> <verifier>")
    });
    let verifier = args.get(4).unwrap_or_else(|| {
        die("verify-settlement-binding needs <manager> <rpc_url> <rollup> <verifier>")
    });
    let binding = require_active_settlement_binding(rpc, manager, Some(verifier), Some(rollup));
    println!(
        "{}",
        serde_json::json!({
            "schemaVersion": 1,
            "status": "active",
            "chainId": rpc_chain_id(rpc),
            "channelId": binding.channel_id,
            "snapshotStateDigest": binding.snapshot_state_digest,
            "participantRoot": binding.participant_root,
            "participantCount": binding.participant_count,
            "rollup": binding.rollup,
            "manager": binding.manager,
            "verifier": binding.verifier,
            "closeFundingMaterializer": binding.materializer,
            "activationCheckpoint": binding.activation_checkpoint,
            "runtimeCodeHashes": binding.runtime_code_hashes,
        })
    );
}

fn cmd_precompute_falcon_aggregate() {
    let state = load_state();
    let ctx = FalconProverContext::new();
    let artifact = cache_falcon_aggregate(&ctx, &state.snapshot.record, &state.snapshot.state)
        .unwrap_or_else(|e| die(format!("precompute-falcon-aggregate: {e}")));
    println!(
        "precompute-falcon-aggregate OK: state {} members {} proof {} bytes",
        artifact.state_digest,
        artifact.member_count,
        artifact.proof.len()
    );
}

/// Permanent tombstone for the retired direct member-set-update command (design spec §2.6).
fn cmd_member_update(_args: &[String]) {
    die(
        "member-update is retired; close the old channel by unanimous consent and migrate all assets and commitments into a newly registered channel",
    );
}

/// ONE-TIME, EXPLICIT migration for a `cli_state.json` written before a replay ledger existed.
///
/// SECURITY: this is the deliberate path that replaces the old silent `#[serde(default)]`. It
/// creates the absent ledger(s) EMPTY — exactly what the default used to do — but it (a) requires
/// the operator to type an acknowledgement that names the consequence, (b) reports precisely which
/// ledgers were created and what becomes replayable, and (c) REFUSES if the file carries any
/// unrecognised key, because an unrecognised key is the signature of a ledger that was RENAMED and
/// whose entries would be thrown away — the incident that motivated all of this.
fn cmd_migrate_state(args: &[String]) {
    const REPLAY_ACK: &str = "--i-understand-this-resets-replay-ledgers";
    const SIGNING_ACK: &str = "--i-understand-this-resets-anti-equivocation-ledger";
    let replay_acked = args.iter().any(|a| a == REPLAY_ACK);
    let signing_acked = args.iter().any(|a| a == SIGNING_ACK);

    let mut obj = read_state_object();
    let known: [&str; 4] = [
        "state_schema_version",
        "controlled",
        "snapshot",
        SETTLEMENT_BINDING_KEY,
    ];
    let unknown: Vec<&String> = obj
        .keys()
        .filter(|k| !known.contains(&k.as_str()) && !REQUIRED_LEDGER_KEYS.contains(&k.as_str()))
        .collect();
    if !unknown.is_empty() {
        die(format!(
            "REFUSING to migrate {STATE_FILE}: unrecognised key(s) {unknown:?}. An unknown key is \
             how a RENAMED security ledger looks from here, and migrating would silently discard \
             its entries. Reconcile the file by hand. Fail-closed."
        ));
    }

    let missing: Vec<&str> = REQUIRED_LEDGER_KEYS
        .iter()
        .copied()
        .filter(|k| !obj.contains_key(*k))
        .collect();
    let missing_signing = missing.contains(&STATE_SIGNING_LEDGER_KEY);
    let missing_exit_kit_receipt = missing.contains(&SIGNER_EXIT_KIT_RECEIPT_KEY);
    let missing_prepared_exit_kit_receipt = missing.contains(&PREPARED_EXIT_KIT_RECEIPT_KEY);
    let missing_replay: Vec<&str> = missing
        .iter()
        .copied()
        .filter(|key| {
            *key != STATE_SIGNING_LEDGER_KEY
                && *key != SIGNER_EXIT_KIT_RECEIPT_KEY
                && *key != PREPARED_EXIT_KIT_RECEIPT_KEY
        })
        .collect();
    let stale_version = obj
        .get("state_schema_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
        < u64::from(STATE_SCHEMA_VERSION);
    let missing_settlement_binding = !obj.contains_key(SETTLEMENT_BINDING_KEY);
    if missing.is_empty() && !stale_version && !missing_settlement_binding {
        println!(
            "migrate-state: nothing to do — {STATE_FILE} already carries every security ledger at \
             schema v{STATE_SCHEMA_VERSION}."
        );
        return;
    }
    if !missing_replay.is_empty() && !replay_acked {
        die(format!(
            "migrate-state would CREATE the replay ledger(s) {missing_replay:?} EMPTY in \
             {STATE_FILE}.\n\
             CONSEQUENCE: every inter-channel transfer and every L1 deposit this channel has \
             already credited/debited becomes replayable ONE more time, because the record that \
             they happened will no longer exist. There is no way to reconstruct the lost entries \
             from this file.\n\
             If that is acceptable, re-run with {REPLAY_ACK}. Fail-closed."
        ));
    }
    if missing_signing && !signing_acked {
        die(format!(
            "migrate-state would CREATE `{STATE_SIGNING_LEDGER_KEY}` EMPTY in {STATE_FILE}.\n\
             CONSEQUENCE: this process cannot know whether its member keys signed a sibling of \
             the current head before this ledger existed. Resetting that history can permit one \
             conflicting successor signature. There is no safe automatic reconstruction.\n\
             If the operator has independently reconciled every prior signed state and accepts \
             this risk, re-run with {SIGNING_ACK}. Fail-closed."
        ));
    }

    for k in &missing_replay {
        obj.insert((*k).to_string(), serde_json::Value::Array(Vec::new()));
    }
    if missing_signing {
        obj.insert(
            STATE_SIGNING_LEDGER_KEY.to_string(),
            serde_json::Value::Object(serde_json::Map::new()),
        );
    }
    if missing_prepared_exit_kit_receipt {
        // Null is exact here: a legacy file was written before any pre-sign kit could exist, and
        // every asset-moving signature stays refused until one is prepared and verified.
        obj.insert(
            PREPARED_EXIT_KIT_RECEIPT_KEY.to_string(),
            serde_json::Value::Null,
        );
    }
    if missing_exit_kit_receipt {
        obj.insert(
            SIGNER_EXIT_KIT_RECEIPT_KEY.to_string(),
            serde_json::Value::Null,
        );
        eprintln!(
            "[state] SECURITY: migrated legacy state with no signer exit-kit receipt to explicit \
             null. H2=0 signing remains disabled until `install-exit-kit` cryptographically \
             verifies and fsyncs an exact public artifact."
        );
    }
    if missing_settlement_binding {
        if Path::new("settlement.json").exists() {
            die(format!(
                "REFUSING to migrate {STATE_FILE}: `{SETTLEMENT_BINDING_KEY}` is absent while \
                 settlement.json exists. The channel may already have a deployed manager; writing \
                 null would drop its exit path and allow a second deployment. Reconstruct the binding from the \
                 deployed manager instead."
            ));
        }
        obj.insert(SETTLEMENT_BINDING_KEY.to_string(), serde_json::Value::Null);
    }
    obj.insert(
        "state_schema_version".to_string(),
        serde_json::Value::from(STATE_SCHEMA_VERSION),
    );
    write_private_json_at(Path::new(STATE_FILE), &serde_json::Value::Object(obj));

    // Prove the migrated file actually loads under the strict path before declaring success.
    let _ = load_state();
    if missing.is_empty() {
        println!("migrate-state OK: {STATE_FILE} stamped schema v{STATE_SCHEMA_VERSION}.");
    } else {
        println!(
            "migrate-state OK: created EMPTY security ledger(s) {missing:?} and stamped schema \
             v{STATE_SCHEMA_VERSION}. SECURITY: replay history and/or state-signing history named \
             above begins at this explicit migration boundary."
        );
    }
}

/// `export-close-deployment-manifest <out.json> <rpc_url>`: emit the release deployment manifest
/// (`DEPLOYMENT_MANIFEST_VERSION`) that `public_close_publisher` pins, from the ACTIVE settlement
/// binding. Every address comes from the durable binding, every runtime code hash recorded at
/// activation is re-read from the chain at the activation checkpoint and must still match, the
/// five constructor-pinned compact-v2 adapters (close, withdrawal-claim, post-close-claim and
/// cancel-close through the settlement verifier; CloseAssetBacking through the materializer) are
/// read back with their cores, config digests and WHIR identifiers and must allow the RPC chain,
/// and the Balance verifier data is hashed from the local canonical bytes. The printed SHA-256 is
/// the publisher's independent `--deployment-manifest-sha256` pin.
fn cmd_export_close_deployment_manifest(args: &[String]) {
    const USAGE: &str = "export-close-deployment-manifest <out.json> <rpc_url>";
    let out_path = args.get(1).unwrap_or_else(|| die(USAGE));
    let rpc = args.get(2).unwrap_or_else(|| die(USAGE));
    let state = load_state();
    let binding = state
        .settlement_binding
        .clone()
        .unwrap_or_else(|| die("no durable settlement binding; run deploy-settlement first"));
    if binding.status != SettlementBindingStatus::Active {
        die("settlement binding is PREPARED, not ACTIVE; no deployment manifest can be exported");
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
    let checkpoint = binding
        .activation_checkpoint
        .as_ref()
        .unwrap_or_else(|| die("ACTIVE settlement binding has no activation checkpoint"));
    let recorded = binding
        .runtime_code_hashes
        .as_ref()
        .unwrap_or_else(|| die("ACTIVE settlement binding has no recorded runtime code hashes"));
    let chain_id = rpc_chain_id(rpc);
    if checkpoint.chain_id != chain_id {
        die(format!(
            "activation checkpoint chain {} differs from RPC chain {chain_id}",
            checkpoint.chain_id
        ));
    }
    if let Some(deployment) = &binding.deployment {
        if deployment.chain_id != chain_id {
            die(format!(
                "deployment intent chain {} differs from RPC chain {chain_id}",
                deployment.chain_id
            ));
        }
    }
    let block = checkpoint.block_number;
    require_settlement_runtime_code_hashes_at(
        rpc,
        &binding.rollup,
        verifier,
        manager,
        materializer,
        recorded,
        block,
    );
    let mut mle_pins = serde_json::Map::new();
    let mut pinned_addresses = HashSet::new();
    for (label, getter) in [
        ("close", "closeMleVerifier()(address)"),
        ("withdrawalClaim", "withdrawalClaimMleVerifier()(address)"),
        ("postCloseClaim", "postCloseClaimMleVerifier()(address)"),
        ("cancelClose", "cancelCloseMleVerifier()(address)"),
    ] {
        let adapter = cast_call_at(rpc, verifier, getter, &[], block);
        let fields = observe_mle_v2_pin_at(rpc, chain_id, label, &adapter, block);
        for key in [
            format!("{label}MleVerifier"),
            format!("{label}MleVerifierCore"),
        ] {
            let address = fields[&key]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            if !pinned_addresses.insert(address) {
                die(format!("{key} reuses another statement's adapter or core"));
            }
        }
        mle_pins.extend(fields);
    }
    let backing_adapter = cast_call_at(
        rpc,
        materializer,
        "backingMleVerifier()(address)",
        &[],
        block,
    );
    let backing_fields = observe_mle_v2_pin_at(rpc, chain_id, "backing", &backing_adapter, block);
    for key in ["backingMleVerifier", "backingMleVerifierCore"] {
        let address = backing_fields[key]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !pinned_addresses.insert(address) {
            die(format!(
                "{key} reuses a settlement statement's adapter or core"
            ));
        }
    }
    mle_pins.extend(backing_fields);
    let manager_deployment_block = binding
        .deployment
        .as_ref()
        .map(|deployment| deployment.start_block)
        .unwrap_or(block);
    if manager_deployment_block > block {
        die("deployment start block is after the activation checkpoint");
    }
    let vd_bytes = read_bounded_regular_file(
        Path::new(BALANCE_VD_FILE),
        MAX_BALANCE_VERIFIER_DATA_BYTES as u64,
        "local Balance verifier data",
    )
    .unwrap_or_else(|error| die(error));
    let vd_sha256 = sha256_bytes(&vd_bytes);
    let topic = |signature: &str| {
        format!(
            "0x{}",
            hex::encode(keccak_hash::keccak(signature.as_bytes()).0)
        )
    };
    let finalize_selector = format!(
        "0x{}",
        hex::encode(
            &keccak_hash::keccak(
                intmax3_zkp::public_close_publisher::FINALIZE_CLOSE_GUARDED_SIGNATURE.as_bytes()
            )
            .0[..4]
        )
    );
    let mut manifest = serde_json::json!({
        "schemaVersion": intmax3_zkp::public_close_publisher::DEPLOYMENT_MANIFEST_VERSION,
        "chainId": chain_id,
        "rollup": binding.rollup,
        "rollupRuntimeCodeHash": recorded.rollup,
        "manager": manager,
        "managerDeploymentBlock": manager_deployment_block,
        "managerRuntimeCodeHash": recorded.manager,
        "closeFundingMaterializer": materializer,
        "closeFundingMaterializerRuntimeCodeHash": recorded.materializer,
        "settlementVerifier": verifier,
        "settlementVerifierRuntimeCodeHash": recorded.verifier,
        "balanceVerifierDataSha256": format!("0x{}", hex::encode(vd_sha256)),
        "mleFixtureSchema": plonky2_mle::fixture_v2::MLE_VERIFIER_FIXTURE_SCHEMA_V2,
        "mleProtocolVersion": plonky2_mle::protocol_schema_v2::MLE_PROTOCOL_VERSION_CURRENT,
        "mleProofAbiSignature": plonky2_mle::protocol_schema_v2::MLE_PROOF_ABI_SIGNATURE_V2,
        "mleProofLayoutHash": format!("0x{}", hex::encode(plonky2_mle::protocol_schema_v2::MLE_PROOF_LAYOUT_HASH_V2)),
        "mleCompactLayoutHash": format!("0x{}", hex::encode(plonky2_mle::protocol_schema_v2::COMPACT_LAYOUT_HASH_V2)),
        "mleCompactProofEncoding": std::str::from_utf8(&plonky2_mle::protocol_schema_v2::COMPACT_MAGIC_V2)
            .unwrap_or_else(|error| die(format!("compact-v2 encoding label is not UTF-8: {error}"))),
        "attestSignedHeadBackingSelector": intmax3_zkp::public_close_publisher::ATTEST_SIGNED_HEAD_BACKING_SELECTOR,
        "submitCloseIntentSelector": intmax3_zkp::public_close_publisher::SUBMIT_CLOSE_SELECTOR,
        "finalizeCloseGuardedSelector": finalize_selector,
        "materializeSignedHeadSelector": intmax3_zkp::public_close_publisher::MATERIALIZE_SIGNED_HEAD_SELECTOR,
        "closeSubmittedTopic": topic(intmax3_zkp::public_close_publisher::CLOSE_SUBMITTED_EVENT),
        "closeFinalizedTopic": topic(intmax3_zkp::public_close_publisher::CLOSE_FINALIZED_EVENT),
        "signedHeadBackingAttestedTopic": topic(intmax3_zkp::public_close_publisher::SIGNED_HEAD_BACKING_ATTESTED_EVENT),
        "signedHeadExitMaterializedTopic": topic(intmax3_zkp::public_close_publisher::SIGNED_HEAD_EXIT_MATERIALIZED_EVENT),
    });
    manifest
        .as_object_mut()
        .expect("deployment manifest is an object")
        .extend(mle_pins);
    let bytes = serde_json::to_vec_pretty(&manifest)
        .unwrap_or_else(|error| die(format!("serialize deployment manifest: {error}")));
    // The publisher parses this file with `deny_unknown_fields`; refuse to write a manifest it
    // would reject so the operator learns about a schema drift here, not at publication.
    intmax3_zkp::public_close_publisher::validate_deployment_manifest_shape(&bytes).unwrap_or_else(
        |error| {
            die(format!(
                "exported deployment manifest is not consumable: {error}"
            ))
        },
    );
    write_private_bytes_at(Path::new(out_path), &bytes);
    println!(
        "export-close-deployment-manifest OK: {out_path} (chain {chain_id}, checkpoint block {block}) \
         sha256 0x{}",
        hex::encode(sha256_bytes(&bytes))
    );
}

fn cmd_install_exit_kit(args: &[String]) {
    let envelope_path = args
        .get(1)
        .unwrap_or_else(|| die("install-exit-kit <public_backing_envelope.json>"));
    let envelope_bytes = read_bounded_regular_file(
        Path::new(envelope_path),
        MAX_PUBLIC_BACKING_ENVELOPE_BYTES as u64,
        "public signer exit-kit envelope",
    )
    .unwrap_or_else(|error| die(error));
    let mut cli = load_state();
    let receipt = verified_signer_exit_kit_receipt(&cli, &envelope_bytes, true)
        .unwrap_or_else(|error| die(format!("REFUSING signer exit-kit install: {error}")));
    // SECURITY (hunt-2 T1-4): an installed kit is what makes this head count as exitable and lets
    // the signer sign on top of it. A kit proved over a history that is not the real chain would
    // do that for a head L1 can never close, so the root is anchored before the receipt exists.
    let backing_root_anchor =
        signer_exit_kit_anchor(receipt.chain_id, receipt.rollup, receipt.backing_root)
            .unwrap_or_else(|error| die(format!("REFUSING signer exit-kit install: {error}")));
    let receipt = SignerExitKitReceipt {
        backing_root_anchor,
        ..receipt
    };

    validate_signer_exit_kit_archive_directory().unwrap_or_else(|error| die(error));
    let archive_path = exit_kit_receipt_archive_path(&receipt);
    match fs::symlink_metadata(&archive_path) {
        Ok(_) => {
            let existing = read_bounded_regular_file(
                &archive_path,
                MAX_PUBLIC_BACKING_ENVELOPE_BYTES as u64,
                "existing content-addressed signer exit-kit envelope",
            )
            .unwrap_or_else(|error| die(error));
            if existing != envelope_bytes {
                die("content-addressed signer exit-kit path contains different bytes");
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write_private_bytes_at(&archive_path, &envelope_bytes);
        }
        Err(error) => die(format!(
            "inspect signer exit-kit archive {}: {error}",
            archive_path.display()
        )),
    }

    // Archive fsync happens first; only then may the small state receipt point to it. A crash can
    // leave an unreferenced content-addressed file, never a receipt naming missing bytes.
    cli.signer_exit_kit_receipt = Some(receipt.clone());
    cli.signer_exit_kit_receipt_verified = true;
    save_state(&cli);
    println!(
        "install-exit-kit OK: verified+fsynced head {} statement ({}, {}, {}) at {}",
        receipt.source_signed_head_digest,
        receipt.channel_id.as_u64(),
        receipt.settled_tx_chain,
        receipt.token_funds_digest,
        archive_path.display()
    );
}

#[cfg(test)]
#[path = "channel_member/falcon_precompute_detach_tests.rs"]
mod falcon_precompute_detach_tests;

#[cfg(test)]
#[path = "channel_member/l1_signer_tests.rs"]
mod l1_signer_tests;

/// ONE-TIME setup: fund the channel with a REAL L1 deposit and cache its base-layer balance proof
/// as the channel's deposit backing (detail2 §F-1). Builds the `BalanceProcessor` (~25s), proves
/// the deposit, and writes the attestation + verifier data + backed-genesis params. Run BEFORE
/// `init`. `setup-backing [fund]` (default = Σ CLI member genesis balances).
fn cmd_setup_backing(args: &[String]) {
    use rand::{SeedableRng as _, rngs::StdRng as DepRng};
    let rpc = args.get(1).cloned().unwrap_or_else(|| {
        die("setup-backing needs <rpc_url> <rollup_addr> [fund] (real on-chain deposit)")
    });
    let rollup = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| die("setup-backing needs <rpc_url> <rollup_addr> [fund]"));
    // EMPTY genesis (`SETUP_BACKING_EMPTY_GENESIS`): no deposit at all, fund 0, settle chain 0 —
    // the balance proof is the bare initial proof, byte-identical in public inputs to the live
    // balance service's `liveInit`, so the live balance binds to the signed genesis trivially and
    // the channel is funded purely through deposit imports. This is how a local relay backs its
    // SECOND and later channels on one shared block producer: `setup-backing` proves a funded
    // genesis against a fresh witness generator, i.e. as the producer's very first block, which
    // only one channel per producer can be. `init` gives every cosigner slot a zero genesis
    // balance when the backing fund is 0 (Σ genesis == fund still holds by construction).
    let empty_genesis = std::env::var("SETUP_BACKING_EMPTY_GENESIS").is_ok();
    let fund: u64 = if empty_genesis {
        0
    } else {
        args.get(3).and_then(|s| s.parse().ok()).unwrap_or_else(|| {
            cli_slots().iter().map(|&s| genesis_amount(s)).sum::<u64>() + DELEGATE_GENESIS
        })
    };
    // hunt-2 T1-7: fix the channel's key derivation FIRST, from the same (RPC chain, Rollup) this
    // command deposits to and pins in the backing. Every later command reads it back from there;
    // none takes it from an argument.
    let key_derivation_record = establish_key_derivation_for_backing(rpc_chain_id(&rpc), &rollup);
    // Fail before proving or opening the L1 signer: accepting an initial deposit first would
    // leave real assets behind when genesis later rejects an unconfigured recovery address.
    preflight_genesis_recipients(channel_id_env());
    let l1_signer = LazyL1Signer::new(&rpc);

    eprintln!("setup-backing: building the balance prover (one-time, ~25s)…");
    let spend = SpendCircuit::<BF, BC, BD>::new();
    let bp = BalanceProcessor::<BF, BC, BD>::new(&spend.data.verifier_data());
    let bwgen = BlockWitnessGeneratorHandle::new(BlockWitnessGenerator::new(&[1, 4, 512]));

    let mut rng = DepRng::seed_from_u64(0x00DE_C0DE ^ channel_id_env() as u64);
    let channel_id =
        ChannelId::new(channel_id_env() as u64).unwrap_or_else(|e| die(format!("{e:?}")));
    let salt = Salt::rand(&mut rng);
    let mut bwg = BalanceWitnessGenerator::new(channel_id, salt, bwgen.clone(), &bp)
        .unwrap_or_else(|e| die(format!("balance witness generator: {e:?}")));

    let deposit_salt = Salt::rand(&mut rng);
    let recipient = calculate_recipient_from_user_id(channel_id, deposit_salt);
    let amount = fund;

    // P5-B option B: optionally DEFER the on-chain deposit to `withdraw` so the withdraw block
    // chain folds the deposit in the exact order its proof models (the standalone fold order).
    // The default makes the REAL on-chain deposit now (detail2 §F-1 backing origin + keystone
    // reconciliation — the browser demo path). When `SETUP_BACKING_NO_ONCHAIN_DEPOSIT` is set
    // (the close-lifecycle E2E), we only build the off-chain balance proof + persist the
    // params; the deposit is made by `withdraw`. SECURITY: fund custody is gated by the
    // withdrawal proof's finalized-root check at exit (IntmaxRollup.sol:1262) — this only
    // changes WHEN the deposit lands on-chain, not whether the eventual L1 exit is backed.
    let no_onchain_deposit =
        empty_genesis || std::env::var("SETUP_BACKING_NO_ONCHAIN_DEPOSIT").is_ok();
    let (depositor, txhash, deposit_index, deposit_block_number) = if no_onchain_deposit {
        let dep_hex = l1_signer.get().address();
        let dep = Address::from_hex(&dep_hex)
            .unwrap_or_else(|e| die(format!("parse depositor address: {e:?}")));
        eprintln!(
            "setup-backing: NO on-chain deposit (P5-B: deferred to `withdraw`); depositor = {dep_hex}."
        );
        // Deferred: there is no journaled deposit yet, so `0`/`0` is the honest identity here —
        // `withdraw` makes the real one and records its own.
        (dep, String::new(), 0u64, 0u64)
    } else {
        // REAL on-chain ETH deposit (detail2 §F-1 backing ORIGIN — no fabrication): the local
        // chain really escrows the value, and we read the deposit back from the
        // receipt.
        eprintln!(
            "setup-backing: real ETH deposit on {rpc} → IntmaxRollup {rollup} (amount {amount})…"
        );
        let recipient_hex = recipient.to_hex();
        // The rollup's LIVE cumulative deposit chain BEFORE this deposit
        // (`_pendingDepositHashChain`, which `deposit()` folds and the last `Deposited` log
        // publishes as `newDepositHashChain`; the public `depositHashChain` is only the
        // processed checkpoint). Several channels may back themselves on ONE shared rollup
        // — the local relay does, because the shared block producer journals a single L1
        // deposit sequence — so this is not necessarily zero.
        let prior_logs = cast(&[
            "logs",
            "--rpc-url",
            &rpc,
            "--from-block",
            "0",
            "--to-block",
            "latest",
            "--address",
            &rollup,
            "Deposited(uint64,address,bytes32,uint32,uint256,bytes32,bytes32)",
            "--json",
        ]);
        let prev_chain = if prior_logs.contains("\"data\":\"0x") {
            let last = prior_logs
                .rsplit("\"data\":\"0x")
                .next()
                .and_then(|s| s.split('"').next())
                .unwrap_or_else(|| die("Deposited log data not found in prior logs"));
            Bytes32::from_hex(&format!("0x{}", abi_word(last, 5)))
                .unwrap_or_else(|e| die(format!("parse prior on-chain depositHashChain: {e:?}")))
        } else {
            Bytes32::default()
        };
        let send_out = cast_signed(
            &rpc,
            l1_signer.get(),
            &[
                "send",
                &rollup,
                "deposit(bytes32,uint32,uint256,bytes32)",
                &recipient_hex,
                "0",
                &amount.to_string(),
                "0x0000000000000000000000000000000000000000000000000000000000000000",
                "--value",
                // The rollup takes exactly the amount plus its non-refundable deposit fee.
                &(u128::from(amount) + rollup_deposit_fee_wei(&rpc, &rollup)).to_string(),
                "--json",
            ],
        );
        let txhash = parse_cast_tx_hash(&send_out, "setup-backing deposit");

        // Read the deposit back from the LIVE receipt: depositor + the on-chain
        // depositHashChain.
        let receipt = cast(&["receipt", &txhash, "--rpc-url", &rpc, "--json"]);
        let data = receipt
            .split("\"data\":\"0x")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap_or_else(|| die("Deposited log data not found in receipt"));
        let depositor = Address::from_hex(&format!("0x{}", &abi_word(data, 0)[24..]))
            .unwrap_or_else(|e| die(format!("parse depositor: {e:?}")));
        let onchain_chain = Bytes32::from_hex(&format!("0x{}", abi_word(data, 5)))
            .unwrap_or_else(|e| die(format!("parse on-chain depositHashChain: {e:?}")));

        // KEYSTONE (fail-closed): the Rust deposit MUST reproduce the on-chain
        // depositHashChain, else the witness would not mirror the real deposit.
        // Refuse to back the channel on any mismatch.
        // The deposit's IDENTITY, not a placeholder. `Deposit::nullifier()` hashes
        // `deposit_index` and `block_number` along with the payment fields, and that nullifier
        // is the leaf pushed onto `settled_tx_chain`. The block producer journals
        // this same deposit as `deposit_index = deposit_counts`, `block_number =
        // block_number + 1` (`BlockWitnessGenerator::add_deposit`), so proving the
        // genesis with `0`/`0` — as this did — mints a DIFFERENT nullifier for the
        // same on-chain deposit. The settle chains then disagree for ever and the
        // resident `LiveBalanceService` can never bind this channel. Both values
        // are required for a real deposit and come from the producer that journaled
        // it; there is no default, because guessing one silently forks the chain again.
        let deposit_index = required_env_u64(DEPOSIT_INDEX_ENV);
        let deposit_block_number = required_env_u64(DEPOSIT_BLOCK_NUMBER_ENV);
        let rust_deposit = Deposit {
            deposit_index: U63::new(deposit_index)
                .unwrap_or_else(|e| die(format!("{DEPOSIT_INDEX_ENV}: {e:?}"))),
            block_number: U63::new(deposit_block_number)
                .unwrap_or_else(|e| die(format!("{DEPOSIT_BLOCK_NUMBER_ENV}: {e:?}"))),
            depositor,
            recipient,
            token_index: 0,
            amount: U256::from(amount),
            aux_data: Bytes32::default(),
        };
        if rust_deposit.hash_with_prev_hash(prev_chain) != onchain_chain {
            die(
                "on-chain depositHashChain != Rust deposit hash — refusing to back the channel with an unreconciled deposit",
            );
        }
        eprintln!(
            "setup-backing: on-chain deposit reconciled (depositHashChain {}, deposit_index \
             {deposit_index}, intmax block {deposit_block_number}).",
            onchain_chain.to_hex()
        );
        (depositor, txhash, deposit_index, deposit_block_number)
    };

    let proof = if empty_genesis {
        eprintln!(
            "setup-backing: EMPTY genesis (SETUP_BACKING_EMPTY_GENESIS) — no deposit, fund 0; the \
             attestation is the bare initial balance proof."
        );
        bwg.balance_proof.clone()
    } else {
        // Feed the REAL on-chain deposit fields into the witness generator → real-deposit-backed
        // proof.
        bwgen
            .borrow_mut()
            .add_deposit(
                depositor,
                recipient,
                0,
                U256::from(amount),
                Bytes32::default(),
            )
            .unwrap_or_else(|e| die(format!("queue deposit: {e:?}")));
        bwgen
            .borrow_mut()
            .add_block(0, &[], 0, Bytes32::default())
            .unwrap_or_else(|e| die(format!("apply deposit block: {e:?}")));

        let dw = bwg
            .receive_deposit_witness(&ReceiveDepositData {
                receiver: recipient,
                deposit_salt,
            })
            .unwrap_or_else(|e| die(format!("receive deposit witness: {e:?}")));
        eprintln!("setup-backing: proving the deposit…");
        let proof = bp
            .prove_receive_deposit(&dw)
            .unwrap_or_else(|e| die(format!("prove deposit: {e:?}")));
        bwg.commit_receive_deposit(&proof, &dw)
            .unwrap_or_else(|e| die(format!("commit deposit: {e:?}")));
        proof
    };
    let pis = bwg
        .get_public_inputs()
        .unwrap_or_else(|e| die(format!("balance pis: {e:?}")));

    fs::write(ATTESTATION_FILE, proof.to_bytes())
        .unwrap_or_else(|e| die(format!("write {ATTESTATION_FILE}: {e}")));
    let vd_bytes = serialize_verifier_data(&bp.balance_vd())
        .unwrap_or_else(|e| die(format!("serialize balance_vd: {e}")));
    fs::write(BALANCE_VD_FILE, vd_bytes)
        .unwrap_or_else(|e| die(format!("write {BALANCE_VD_FILE}: {e}")));
    // A-3 P1: source the REAL L1-close anchor = the rollup's current finalized state root. See the
    // ChannelFund.intmax_state_root note above for why this is fund-safe regardless of value.
    let finalized_root_hex = cast(&[
        "call",
        &rollup,
        "latestFinalizedStateRoot()",
        "--rpc-url",
        &rpc,
    ])
    .trim()
    .to_string();
    let intmax_state_root = Bytes32::from_hex(&finalized_root_hex)
        .unwrap_or_else(|e| die(format!("parse latestFinalizedStateRoot(): {e:?}")));
    if intmax_state_root == Bytes32::default() {
        eprintln!(
            "setup-backing WARNING: IntmaxRollup has no finalized state root yet (genesis/zero). The \
             channel's L1-close anchor will be zero. This is FUND-SAFE (the withdrawal proof's \
             finalized-root check gates the actual exit), but the close anchor is a placeholder until \
             a validity block is finalized (liveness caveat; see a3-close-lifecycle-spec.md Threat 7)."
        );
    }
    // SECURITY (§10.6 L2): record the backing deposit's existence EXPLICITLY. `Deferred` is a
    // positive statement ("no backing deposit is on-chain yet"), not the absence of a hash — the
    // import guard prints that conclusion instead of silently skipping itself.
    let (backing_deposit_status, backing_deposit_txs) = if no_onchain_deposit {
        (BackingDepositStatus::Deferred, Vec::new())
    } else {
        (BackingDepositStatus::Landed, vec![txhash.clone()])
    };
    write_private_json(
        BACKING_FILE,
        &ChannelBacking {
            settled_tx_chain: pis.settled_tx_chain.to_hex(),
            // A-3 P1: REAL L1-close anchor (rollup latestFinalizedStateRoot at backing time).
            intmax_state_root: intmax_state_root.to_hex(),
            fund,
            rollup: rollup.clone(),
            deposit_tx: txhash.clone(),
            backing_deposit_txs,
            backing_deposit_status,
            deposit_salt: Some(deposit_salt),
            deposit_recipient: recipient.to_hex(),
            base_private_state: Some(bwg.full_private_state.clone()),
            deposit_index,
            deposit_block_number,
            key_derivation: key_derivation_record,
        },
    );
    // SECURITY (§10.2, second aggravating detail): this line used to say "REAL on-chain deposit"
    // UNCONDITIONALLY, so in deferred mode stdout read `… tx )` with an empty hash while the only
    // warning went to stderr. An operator — or a stdout-scraping script — was told a deposit had
    // been made when none had. Report what actually happened, on the stream that is read.
    let settled = pis.settled_tx_chain.to_hex();
    let channel = channel_id_env();
    if no_onchain_deposit {
        println!(
            "setup-backing OK: NO on-chain deposit made — DEFERRED to `withdraw` \
             (SETUP_BACKING_NO_ONCHAIN_DEPOSIT is set). Channel {channel} is backed by an \
             off-chain balance proof only until `withdraw` runs (IntmaxRollup {rollup}); \
             settled_tx_chain={settled}. Now run `init`."
        );
    } else {
        println!(
            "setup-backing OK: REAL on-chain deposit {fund} to channel {channel} (IntmaxRollup \
             {rollup}, tx {txhash}); settled_tx_chain={settled}. Now run `init`."
        );
    }
}

#[cfg(test)]
#[path = "channel_member/close_head_fallback_tests.rs"]
mod close_head_fallback_tests;

fn cmd_close(args: &[String]) {
    let manager = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| die("close needs <manager_addr> [rpc_url]"));
    let rpc = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "http://localhost:8545".to_string());
    let supplied_sv = std::env::var("CLOSE_SV")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let settlement_binding =
        require_active_settlement_binding(&rpc, &manager, supplied_sv.as_deref(), None);
    let sv = supplied_sv.unwrap_or_else(|| {
        settlement_binding
            .verifier
            .clone()
            .unwrap_or_else(|| die("ACTIVE settlement binding has no verifier"))
    });
    let l1_signer = LazyL1Signer::new(&rpc);

    // Phase control (opt-in; default = the combined requestClose + submitCloseIntent flow):
    //   CLOSE_REQUEST_ONLY=1 → A26 requestClose-only (freeze + grace), NO proving, return early.
    //   CLOSE_SKIP_REQUEST=1 → A28 submit-intent / A29 challenge: skip requestClose (the channel is
    //     already ClosePending), build the proof and submit the (possibly higher-version) intent.
    // SECURITY: pure on-chain call-sequence control; the proof + the manager/verifier gate every
    // soundness property. Skipping requestClose cannot weaken the close — submitCloseIntent still
    // verifies the wrapped MLE proof and the manager enforces challenge ordering (epoch, version).
    let skip_request = std::env::var("CLOSE_SKIP_REQUEST").is_ok();
    if std::env::var("CLOSE_REQUEST_ONLY").is_ok() {
        if !skip_request {
            // Immunefi #105667: inside the thaw that follows a cancel `requestClose` reverts
            // `ChannelThawing`. Say so, with the time, instead of sending a transaction that
            // reverts.
            refuse_close_request_inside_thaw(&rpc, &manager);
        }
        eprintln!(
            "[close] guarded requestClose on manager {manager} (A26 request-only phase, no proving)…"
        );
        send_guarded_member_close_request(&rpc, &manager, l1_signer.get());
        if let Ok(secs) = std::env::var("CLOSE_ADVANCE_TIME") {
            eprintln!(
                "[close] advancing chain time by {secs}s (evm_increaseTime) to pass the grace window…"
            );
            cast(&["rpc", "evm_increaseTime", &secs, "--rpc-url", &rpc]);
            cast(&["rpc", "evm_mine", "--rpc-url", &rpc]);
        }
        println!(
            "[close] requestClose submitted; channel ClosePending. Run submit-intent (CLOSE_SKIP_REQUEST=1) after the grace window."
        );
        return;
    }

    // F4: resolve the contracts checkout NOW — the staging + forge step at the end of this command
    // is the ONLY thing here that touches it, and reaching it after the close proof is what made a
    // path error cost a full proof. (Not hoisted above the CLOSE_REQUEST_ONLY branch on purpose:
    // that branch is a pure `cast send` and legitimately needs no checkout.)
    let contracts_dir = require_contracts_dir("close", &["script/RunClose.s.sol"]);
    if !skip_request {
        // Immunefi #105667: the same thaw refusal for the combined flow, BEFORE the heavy close
        // proof is built. It follows the contracts resolution so a wrong checkout is still the
        // first thing this command reports (F4).
        refuse_close_request_inside_thaw(&rpc, &manager);
    }

    // Load the final signed state and the base-layer balance proof.
    //
    // SECURITY (detached close signing, design Option A): this command derives NO co-signer key.
    // The N-of-N Falcon cosignatures the close proof needs are already in the head state — every
    // route to becoming the head runs `verify_all_signatures` (`finalize`) or constructs the full
    // set (`create-channel` / `cosign`), and those signatures are over `state.signing_digest()`,
    // which IS the digest the close circuit binds. Re-deriving keys here to re-mint equivalent
    // signatures is what forced one process to hold every member's secret key; it is gone.
    let st = load_state();
    let (balance_vd, att, backing) = load_backing();
    if strip0x(&backing.rollup) != strip0x(&settlement_binding.rollup) {
        die(format!(
            "channel backing rollup {} differs from durable ACTIVE rollup {}",
            backing.rollup, settlement_binding.rollup
        ));
    }
    // Immunefi #104962: when the channel's newest signed post carries a successor this member
    // holds a verified exit kit for but not the full signature set, that posted head is the only
    // closable one, in posted-head mode and only once its block is finalized.
    let posted_head = resolve_posted_head_close(
        &st,
        &rpc,
        &backing.rollup,
        settlement_binding.materializer.as_deref(),
    );
    let posted_head_block_number = posted_head.as_ref().map(|head| head.posted_block_number);
    // M7: close the latest head only when its backing root is finalized on L1; otherwise the
    // newest archived predecessor that is (see `resolve_close_head`). Never the latest head blind.
    let (record, state, balance_proof_bytes) = match posted_head {
        Some(head) => (head.record, head.state, head.balance_proof),
        None => resolve_close_head(&st, &rpc, &backing.rollup, att.balance_proof.clone()),
    };
    let member_count = state.balance_state.member_count as usize;
    let balance_proof =
        ProofWithPublicInputs::<BF, BC, BD>::from_bytes(balance_proof_bytes, &balance_vd.common)
            .unwrap_or_else(|e| die(format!("deserialize balance proof: {e}")));

    eprintln!(
        "[close] building close witness (member_count={member_count}) + proving close circuit + MLE (HEAVY)…"
    );
    let prover = CloseProver::new(&balance_vd);
    let (witness, close_proof) = match posted_head_block_number {
        // Signature mode: the head carries its complete N-of-N.
        None => {
            let falcon_artifact = cache_falcon_aggregate(prover.falcon_context(), &record, &state)
                .unwrap_or_else(|e| die(format!("Falcon aggregate cache: {e}")));
            let witness = prover
                .build_full_witness_from_aggregate(&record, &state, &falcon_artifact, balance_proof)
                .unwrap_or_else(|e| die(format!("build close witness: {}", e.0)));
            let close_proof = prover
                .prove(&witness)
                .unwrap_or_else(|e| die(format!("close proof: {}", e.0)));
            (witness, close_proof)
        }
        // Posted-head mode: no member signature; L1's finalized record authenticates the head.
        Some(posted_block_number) => {
            let witness = prover
                .build_full_witness_for_posted_head(&record, &state, balance_proof)
                .unwrap_or_else(|e| die(format!("build posted-head close witness: {}", e.0)));
            let close_proof = prover
                .prove_posted_head(&witness, posted_block_number)
                .unwrap_or_else(|e| die(format!("posted-head close proof: {}", e.0)));
            (witness, close_proof)
        }
    };
    let mle_json = prover
        .prove_mle(&close_proof)
        .unwrap_or_else(|e| die(format!("close MLE: {}", e.0)));

    // Descriptor from the PROVED close public inputs (the 103 raw close limbs the manager
    // re-binds).
    let pi_limbs = close_proof.public_inputs[..CHANNEL_CLOSE_PUBLIC_INPUTS_LEN].to_u64_vec();
    let pis = ChannelClosePublicInputs::from_u64_slice(&pi_limbs)
        .unwrap_or_else(|e| die(format!("decode close PIs: {e:?}")));
    // Limbs 65..66 name the proof's statement (0 = the N members signed; n = the recorded head
    // of finalized block n). Never submit a proof whose mode is not the one selected above.
    if pis.snapshot_medium_block_number != posted_head_block_number.unwrap_or(0) {
        die("close proof exposes a head-authentication mode other than the selected one");
    }
    let member_pk_gs: Vec<String> = witness
        .member_auth
        .iter()
        .map(|a| a.pk_g.to_string())
        .collect();
    let descriptor = CloseIntentDescriptor {
        channel_id: pis.channel_id.channel_id(),
        close_nonce: pis.close_nonce,
        final_epoch: pis.final_epoch,
        final_small_block_number: pis.final_small_block_number,
        close_freeze_nonce: pis.close_freeze_nonce,
        final_channel_state_digest: pis.final_channel_state_digest.to_string(),
        final_balance_state_h1: pis.final_balance_state_h1.to_string(),
        channel_fund_amount: pis.channel_fund_amount.to_string(),
        channel_fund_intmax_state_root: pis.channel_fund_intmax_state_root.to_string(),
        burn_tx_hash: pis.burn_tx_hash.to_string(),
        close_withdrawal_digest: pis.close_withdrawal_digest.to_string(),
        snapshot_medium_block_number: pis.snapshot_medium_block_number,
        final_state_version: pis.final_state_version,
        final_settled_tx_chain: pis.final_settled_tx_chain.to_string(),
        final_settled_tx_accumulator_root: pis.final_settled_tx_accumulator_root.to_string(),
        close_intent_digest: pis.close_intent_digest.to_string(),
        member_set_commitment: pis.member_set_commitment.to_string(),
        member_count: pis.member_count,
        delegate_count: pis.delegate_count,
        member_pk_gs,
        // Multi-token (§N-6): the SAME signed state the close witness proved — the verifier's
        // tokenFundsDigest recompute over these must equal the proof's PI limbs 95..103.
        channel_fund_amounts: state
            .channel_fund
            .amounts
            .iter()
            .map(|a| a.to_string())
            .collect(),
        token_registry: state.balance_state.token_registry.to_vec(),
        token_count: state.balance_state.token_count,
    };

    fs::write(CLOSE_INTENT_MLE_FILE, &mle_json)
        .unwrap_or_else(|e| die(format!("write {CLOSE_INTENT_MLE_FILE}: {e}")));
    write_json(CLOSE_INTENT_FILE, &descriptor);

    // A30 prerequisite: persist the EXACT pending `CloseIntent` (lossless serde) so a later
    // `cancel-close` reconstructs the same close_intent_digest the manager just froze on-chain.
    // Reconstructed identically to `cmd_claim` from the state that was closed; all legacy
    // metadata fields are derived canonically by `CloseIntent::new`.
    let close_tx = CloseWithdrawal {
        channel_id: state.channel_id,
        final_channel_state_digest: state.digest,
        final_balance_state_h1: state.balance_state.h1(),
        intmax_state_root: state.channel_fund.intmax_state_root,
        burn_tx_hash: Bytes32::default(),
        burn_amount: state.channel_fund.amounts[0],
        zkp: Vec::new(),
    };
    let mut close_intent = CloseIntent::new(&state, &close_tx)
        .unwrap_or_else(|e| die(format!("reconstruct close intent for persistence: {e:?}")));
    // The posted block of a posted-head close (0 in signature mode); not part of the digest.
    close_intent.snapshot_medium_block_number = pis.snapshot_medium_block_number;
    write_json(CLOSE_INTENT_FULL_FILE, &close_intent);
    println!(
        "[close] wrote {CLOSE_INTENT_FILE} + {CLOSE_INTENT_MLE_FILE} + {CLOSE_INTENT_FULL_FILE} (close_intent_digest {})",
        pis.close_intent_digest.to_hex()
    );

    // `submitCloseIntent` admits a head only when its backing is attested; attest it BEFORE the
    // freeze, so a head that cannot be backed never leaves the channel frozen behind a revert.
    attest_close_head_backing(
        &rpc,
        &manager,
        &settlement_binding,
        &st,
        &state,
        &balance_vd,
        l1_signer.get(),
    );

    // ── On-chain: requestClose (freeze) then submitCloseIntent (large calldata → forge step). ──
    // When CLOSE_SKIP_REQUEST is set (A28 submit-after-request / A29 challenge), the channel is
    // ALREADY ClosePending — skip requestClose (it would revert) and go straight to the intent.
    if skip_request {
        eprintln!(
            "[close] CLOSE_SKIP_REQUEST set: skipping requestClose (submit-intent / challenge on an already-pending close)…"
        );
    } else {
        eprintln!("[close] guarded requestClose on manager {manager}…");
        send_guarded_member_close_request(&rpc, &manager, l1_signer.get());
    }

    // GRACE: the manager rejects the FIRST close intent until `GRACE_BEFORE_PROCESS_SECS` (600s)
    // after requestClose (so members can settle any pending tx first). In production this is real
    // wall-clock waiting; on a dev chain set `CLOSE_ADVANCE_TIME=<secs>` to fast-forward via
    // anvil's evm_increaseTime so `submitCloseIntent` is not rejected with
    // `GracePeriodNotElapsed`. (A challenge replaces an existing intent, so no new grace applies.)
    if !skip_request && std::env::var("CLOSE_ADVANCE_TIME").is_ok() {
        let secs = std::env::var("CLOSE_ADVANCE_TIME").unwrap();
        eprintln!(
            "[close] advancing chain time by {secs}s (evm_increaseTime) to pass the close grace window…"
        );
        cast(&["rpc", "evm_increaseTime", &secs, "--rpc-url", &rpc]);
        cast(&["rpc", "evm_mine", "--rpc-url", &rpc]);
    }

    // The RunClose forge step reads the close artifacts from `contracts/test/data/sepolia_close_*`
    // and submits the large-struct calldata. Stage the just-generated artifacts there and run it.
    let data_dir = contracts_dir.join("test/data");
    fs::copy(
        CLOSE_INTENT_FILE,
        data_dir.join("sepolia_close_intent.json"),
    )
    .unwrap_or_else(|e| die(format!("stage close_intent.json: {e}")));
    fs::copy(
        CLOSE_INTENT_MLE_FILE,
        data_dir.join("sepolia_close_intent_mle.json"),
    )
    .unwrap_or_else(|e| die(format!("stage close_intent_mle.json: {e}")));
    eprintln!("[close] submitCloseIntent via forge RunClose step…");
    broadcast_run_close_step(
        &contracts_dir,
        &rpc,
        l1_signer.get(),
        ("closeIntentStep()", "submitCloseIntent"),
        &[
            ("ROLLUP", backing.rollup.as_str()),
            ("MANAGER", manager.as_str()),
            ("SV", sv.as_str()),
        ],
        "forge submitCloseIntent step failed (set CLOSE_SV to the settlement verifier address; ensure the close VK is initialized)",
    );
    // The posted-head line is read by `api/lib/posted-head-close.js`; keep its shape.
    if let Some(posted_block_number) = posted_head_block_number {
        println!(
            "[close] close intent submitted on-chain in POSTED-HEAD mode (rollup block {posted_block_number}, head {}).",
            pis.final_channel_state_digest.to_hex()
        );
    }
    println!(
        "[close] close intent submitted on-chain. Wait the challenge period, then run `settle`."
    );
}

fn cmd_settle(args: &[String]) {
    let manager = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| die("settle needs <manager_addr> [rpc_url]"));
    let rpc = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "http://localhost:8545".to_string());
    require_active_settlement_binding(&rpc, &manager, None, None);
    let l1_signer = LazyL1Signer::new(&rpc);
    let (close_intent_digest, close_request_generation) =
        durable_pending_close_guard(&rpc, &manager);
    eprintln!(
        "[settle] finalizeCloseGuarded on manager {manager} for generation {close_request_generation} (the challenge period must have elapsed)…"
    );
    let generation = close_request_generation.to_string();
    refuse_settle_on_stale_backing(&rpc, &manager, &close_intent_digest, &generation);
    cast_signed(
        &rpc,
        l1_signer.get(),
        &[
            "send",
            &manager,
            "finalizeCloseGuarded(bytes32,uint64)",
            &close_intent_digest,
            &generation,
        ],
    );
    println!(
        "[settle] channel finalized (Closed). Now run `withdraw` (rollup → manager) then `claim`."
    );
}

/// Prove a withdrawal claim on behalf of a wallet-held slot (`claim_delegation`). The wallet
/// exports the delegation (its slot view of the closed state, the finalized close context and
/// the slot's Regev key pair); this command returns the public claim artifact the wallet then
/// checks and submits itself. Usage:
///   channel_member prove-claim-delegation < delegation.json > artifact.json
/// The delegation holds a secret key, so it is read from stdin only: it never touches the disk
/// or the argument list.
fn cmd_prove_claim_delegation() {
    use std::io::{Read as _, Write as _};
    let mut raw = String::new();
    std::io::stdin()
        .take(16 << 20)
        .read_to_string(&mut raw)
        .unwrap_or_else(|e| die(format!("prove-claim-delegation: read delegation: {e}")));
    let delegation: intmax3_zkp::claim_delegation::ClaimDelegation = serde_json::from_str(&raw)
        .unwrap_or_else(|e| die(format!("prove-claim-delegation: malformed delegation: {e}")));
    {
        use zeroize::Zeroize as _;
        raw.zeroize();
    }
    eprintln!(
        "[prove-claim-delegation] channel {} slot {} token slot {}: proving (HEAVY)…",
        delegation.view.state.channel_id.channel_id(),
        delegation.view.slot,
        delegation.token_slot
    );
    let artifact = delegation
        .prove()
        .unwrap_or_else(|e| die(format!("prove-claim-delegation: {e}")));
    let json = serde_json::to_string(&artifact)
        .unwrap_or_else(|e| die(format!("prove-claim-delegation: encode artifact: {e}")));
    std::io::stdout()
        .write_all(json.as_bytes())
        .unwrap_or_else(|e| die(format!("prove-claim-delegation: write artifact: {e}")));
}

/// A-3 P4: a member claims their slot balance from the CLOSED channel. Builds the withdrawal-claim
/// MLE proof via the verified `WithdrawalClaimProver` (the amount is DERIVED by decrypting the
/// member's own slot ciphertext, so it cannot over-claim), submits it (`submitWithdrawalClaim` via
/// the forge step), then consumes that proof's exact nullifier-scoped payout
/// (`claimWithdrawalCredit(bytes32)`). Usage:
///   channel_member claim <manager_addr> <member_slot> [rpc_url] [token_slot]
/// `token_slot` (OPTIONAL, default 0 = genesis token): claims are per (member slot, token slot);
/// the circuit resolves + proves the base token_index the Manager pays (§N-6). Native and ERC-20
/// payouts use the same nullifier-scoped entry point; unsafe aggregate overloads are never called.
/// env: CLAIM_RECIPIENT (the member's registered L1 address; also the claimWithdrawalCredit
/// caller). Close metadata is reconstructed canonically from the finalized signed state.
fn cmd_claim(args: &[String]) {
    let manager = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| die("claim needs <manager_addr> <member_slot> [rpc_url] [token_slot]"));
    let member_slot: u32 = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| die("claim needs <member_slot>"));
    let rpc = args
        .get(3)
        .cloned()
        .unwrap_or_else(|| "http://localhost:8545".to_string());
    let token_slot: u8 = args
        .get(4)
        .map(|s| s.parse().unwrap_or_else(|_| die("bad [token_slot]")))
        .unwrap_or(0);
    require_active_settlement_binding(&rpc, &manager, None, None);
    let recipient = claim_recipient_from_env();
    let l1_signer = LazyL1Signer::new(&rpc);

    // A33 pull-only phase (opt-in): replay the exact proof-scoped nullifier recorded with the
    // submitted claim. Aggregate recipient/token credit entry points are permanently disabled.
    if std::env::var("CLAIM_PULL_ONLY").is_ok() {
        let recipient_hex = recipient.to_hex();
        let descriptor: WithdrawalClaimDescriptor = read_json("withdrawal_claim.json");
        let nullifier = Bytes32::from_hex(&descriptor.withdrawal_nullifier)
            .unwrap_or_else(|e| die(format!("withdrawal_claim.json nullifier: {e:?}")));
        let descriptor_recipient = Address::from_hex(&descriptor.recipient)
            .unwrap_or_else(|e| die(format!("withdrawal_claim.json recipient: {e:?}")));
        if descriptor_recipient != recipient {
            die("pull-only withdrawal claim recipient differs from CLAIM_RECIPIENT");
        }
        eprintln!(
            "[claim] claimWithdrawalCredit({nullifier}) pull-only (recipient {recipient_hex})…"
        );
        claim_withdrawal_credit_bound(
            &rpc,
            l1_signer.get(),
            &manager,
            nullifier,
            recipient,
            descriptor.token_index,
            descriptor.amount,
        );
        println!(
            "[claim] pull-only OK: recipient {recipient_hex} consumed withdrawal payout {nullifier}."
        );
        return;
    }

    // F4: resolve + validate the contracts checkout BEFORE the heavy claim proof (see
    // `require_contracts_dir`). The CLAIM_PULL_ONLY branch above is a pure `cast send` and
    // deliberately stays above this line.
    let contracts_dir = require_contracts_dir("claim", &["script/RunClose.s.sol"]);

    let st = load_state();
    let state = st.snapshot.state.clone();
    let final_balance_state = state.balance_state.clone();
    // Reconstruct the finalized close (MUST match what `close` submitted: same params + state).
    let close_tx = CloseWithdrawal {
        channel_id: state.channel_id,
        final_channel_state_digest: state.digest,
        final_balance_state_h1: state.balance_state.h1(),
        intmax_state_root: state.channel_fund.intmax_state_root,
        burn_tx_hash: Bytes32::default(),
        burn_amount: state.channel_fund.amounts[0],
        zkp: Vec::new(),
    };
    let close_intent = CloseIntent::new(&state, &close_tx)
        .unwrap_or_else(|e| die(format!("reconstruct close intent: {e:?}")));

    // F8: the claimant's identity is the one the SIGNED slot leaf commits, or this command refuses.
    let keys = claim_keys_for_slot("claim", &st.controlled, &final_balance_state, member_slot);
    let member_pk_g = keys.pk_g();
    // The recipient is bound to the cosigner-signed per-slot exit address (B-1b). The witness
    // builder enforces this too (`WithdrawalClaimWitness` → RecipientMismatch); checking it here
    // just moves a certain failure ahead of the proof instead of after it.
    let leaf_recipient = final_balance_state.recipients[member_slot as usize];
    if recipient != leaf_recipient {
        die(format!(
            "claim: CLAIM_RECIPIENT {} is not slot {member_slot}'s signed exit address {}. The \
             claim circuit opens that leaf field and binds it to the payout recipient, so a claim \
             naming any other address cannot verify. Fail-closed BEFORE proving.",
            recipient.to_hex(),
            leaf_recipient.to_hex()
        ));
    }

    eprintln!(
        "[claim] building withdrawal claim for slot {member_slot} token {token_slot} + proving (HEAVY)…"
    );
    let prover = WithdrawalClaimProver::new();
    let witness = prover
        .build_full_witness(
            &final_balance_state,
            member_slot as usize,
            token_slot,
            member_pk_g,
            &keys.regev_pk,
            &keys.regev_sk,
            recipient,
            &close_intent,
            &close_tx,
            RegevSecurityLevel::Production,
        )
        .unwrap_or_else(|e| die(format!("build withdrawal claim: {}", e.0)));
    // A zero claim proves and lands on L1, then `claimWithdrawalCredit` reverts with
    // NoWithdrawalCredit: stop before the proof instead of paying for it.
    if witness.public_inputs.amount == 0 {
        die(format!(
            "claim: slot {member_slot} holds no balance of token {token_slot} in the closed state; nothing to claim"
        ));
    }
    let proof = prover
        .prove(&witness)
        .unwrap_or_else(|e| die(format!("withdrawal claim proof: {}", e.0)));
    let mle_json = prover
        .prove_mle(&proof)
        .unwrap_or_else(|e| die(format!("withdrawal claim MLE: {}", e.0)));

    let pi_limbs = proof.public_inputs[..WITHDRAWAL_CLAIM_PUBLIC_INPUTS_LEN].to_u64_vec();
    let pis = WithdrawalClaimPublicInputs::from_u64_slice(&pi_limbs)
        .unwrap_or_else(|e| die(format!("decode withdrawal-claim PIs: {e:?}")));
    let descriptor = WithdrawalClaimDescriptor {
        close_intent_digest: pis.close_intent_digest.to_string(),
        member_pk_g: pis.member_pk_g.to_string(),
        recipient: pis.recipient.to_hex(),
        user_amount_digest: pis.user_amount_digest.to_string(),
        amount: pis.amount,
        withdrawal_nullifier: pis.withdrawal_nullifier.to_string(),
        token_slot: pis.token_slot,
        token_index: pis.token_index,
    };

    let wc_file = "withdrawal_claim.json";
    let wc_mle_file = "withdrawal_claim_mle.json";
    fs::write(wc_mle_file, &mle_json).unwrap_or_else(|e| die(format!("write {wc_mle_file}: {e}")));
    write_json(wc_file, &descriptor);
    println!(
        "[claim] wrote {wc_file} + {wc_mle_file} (amount {})",
        pis.amount
    );

    // Stage for the forge submit step, submit, then pull the credit (caller MUST be the recipient).
    let data_dir = contracts_dir.join("test/data");
    fs::copy(wc_file, data_dir.join("sepolia_withdrawal_claim.json"))
        .unwrap_or_else(|e| die(format!("stage withdrawal_claim.json: {e}")));
    fs::copy(
        wc_mle_file,
        data_dir.join("sepolia_withdrawal_claim_mle.json"),
    )
    .unwrap_or_else(|e| die(format!("stage withdrawal_claim_mle.json: {e}")));
    eprintln!("[claim] submitWithdrawalClaim via forge…");
    broadcast_run_close_step(
        &contracts_dir,
        &rpc,
        l1_signer.get(),
        ("submitWithdrawalClaimStep()", "submitWithdrawalClaim"),
        &[("MANAGER", manager.as_str())],
        "forge submitWithdrawalClaim step failed (ensure the withdrawal-claim VK is initialized and funds were pulled into the manager)",
    );
    let recipient_hex = recipient.to_hex();
    eprintln!(
        "[claim] claimWithdrawalCredit({}) for exact proof payout (recipient {recipient_hex})…",
        pis.withdrawal_nullifier
    );
    claim_withdrawal_credit_bound(
        &rpc,
        l1_signer.get(),
        &manager,
        pis.withdrawal_nullifier,
        recipient,
        pis.token_index,
        pis.amount,
    );
    println!(
        "[claim] OK: recipient {recipient_hex} consumed proof payout {} (token {}, amount {}).",
        pis.withdrawal_nullifier, pis.token_index, pis.amount
    );
}

#[cfg(test)]
#[path = "channel_member/pending_close_abi_tests.rs"]
mod pending_close_abi_tests;

/// A-3 H-3 C1 (A30): cancel a PENDING on-chain close by proving the N members kept operating at a
/// strictly HIGHER `state_version` than the close froze. Builds the REAL cancel-close MLE/WHIR
/// proof via `CancelCloseProver` (revived head + the persisted pending `CloseIntent`), writes the
/// artifacts, and submits `cancelClose(request, proof)` via the forge `RunClose` step. Usage:
///   channel_member cancel-close <manager_addr> [rpc_url]
/// env: CANCEL_SV (settlement verifier address, forwarded to the forge step).
///
/// PRECONDITION: a close is pending on the Manager (submitted by ANY party; the intent is read back
/// from `getPendingClose()`, hunt-2 T1-2) AND this host's channel head is a co-signed state with a
/// strictly higher `state_version` (the revived state the members co-signed). The
/// circuit + manager enforce both: revived_version > close.final_state_version, the era fence
/// (revived.close_freeze_nonce + 1 == close.close_freeze_nonce), and `close_intent_digest` ==
/// `pendingClose.closeIntentDigest`. Any mismatch fails closed (no fund movement in cancelClose).
///
/// TIMING (Immunefi #105667, #104920, #104992). A cancel is for one case: the newer signed head
/// is NOT backable yet because its block was withheld by this very freeze (a newer BACKED head
/// replaces the pending close through `close` with CLOSE_SKIP_REQUEST=1 instead). The Manager
///   - admits a cancel only `min(3600 s, challengePeriod / 2)` after the era's first intent
///     (`CancelTooEarly(notBefore)`): this command still builds and saves the proof, then exits
///     naming `notBefore`; re-running it at that time submits the saved proof without re-proving;
///   - admits ONE cancel per close-intent digest (`CloseAlreadyCancelledOnce()`): this command
///     refuses before proving, a second cancel can never be admitted;
///   - after a cancel refuses every `requestClose` until `closeThawUntil` (`ChannelThawing`): that
///     window is for the block producer to post the withheld block, and this command prints it.
/// A refusal prints `close-timing-refusal: {json}` on stderr and signs nothing.
fn cmd_cancel_close(args: &[String]) {
    let manager = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| die("cancel-close needs <manager_addr> [rpc_url]"));
    let rpc = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "http://localhost:8545".to_string());
    // hunt-2 T1-2 (delegate side): a participant that holds a co-signed head but no co-signer
    // state runs this command on that head alone (`CANCEL_SIGNED_HEAD`).
    let detached_head = detached_cancel_head(&rpc, &manager);
    if detached_head.is_none() {
        require_active_settlement_binding(&rpc, &manager, None, None);
    }
    let l1_signer = LazyL1Signer::new(&rpc);
    // F4: resolve + validate the contracts checkout BEFORE the heavy cancel proof (see
    // `require_contracts_dir`). A cancel that dies on a path lookup after proving is worse than a
    // cancel that never started: the challenge window is what a cancel is racing.
    let contracts_dir = require_contracts_dir("cancel-close", &["script/RunClose.s.sol"]);

    // Before the heavy proof: is there a close to cancel, and can a cancel of it ever be admitted?
    let (timing, pending_digest) = read_close_timing(&rpc, &manager);
    let pending_digest = pending_digest.unwrap_or_else(|| {
        die(
            "cancel-close: no close intent is pending on this manager (CloseNotActive); nothing \
             to cancel",
        )
    });
    if let Some(refusal) = timing.cancel_close_refusal() {
        if refusal.retry_at().is_none() {
            die_close_timing("cancelClose", &refusal);
        }
        // Too early only: build the proof now, submit when the Manager admits it (below).
        eprintln!("[cancel-close] {refusal}");
    }

    // The REVIVED (later) signed state is the current committed head. It already carries the N-of-N
    // cosignatures over its own IMCH digest, which is exactly what the cancel circuit binds.
    //
    // SECURITY (detached close signing, design Option A / X-3): this command derives NO co-signer
    // key either. Cancelling a hostile close used to require all N secret keys, which meant only
    // the coordinator could cancel — the very party a cancel defends against. Any holder of a
    // later co-signed head can now build this proof.
    let (record, revived_state) = match detached_head {
        Some(head) => head,
        None => {
            let st = load_state();
            (st.snapshot.record.clone(), st.snapshot.state.clone())
        }
    };
    let member_count = revived_state.balance_state.member_count as usize;

    // The PENDING close being cancelled — the EXACT `CloseIntent` `close` froze on-chain, read back
    // losslessly (NOT a hex-string descriptor round-trip), so the proof's `close_intent_digest`
    // matches `pendingClose.closeIntentDigest` or the manager rejects (CloseIntentDigestMismatch).
    //
    // SECURITY (hunt-2 T1-2): the source is L1, not `close_intent_full.json`. That file exists
    // only on the host that submitted the close, and the close a cancel defends against is one
    // somebody ELSE submitted.
    let (l1_digest, close_intent) =
        read_pending_close_intent(&rpc, &manager, revived_state.channel_id).unwrap_or_else(|| {
            die("cancel-close: the pending close was removed while this command was starting; nothing sent")
        });
    if l1_digest != pending_digest {
        die(format!(
            "cancel-close: the pending close changed while this command was starting (was {}, now {}); nothing sent",
            pending_digest.to_hex(),
            l1_digest.to_hex()
        ));
    }
    if revived_state.balance_state.state_version <= close_intent.final_state_version {
        die(format!(
            "cancel-close: head state_version {} must be STRICTLY > the pending close final_state_version {} \
             (the channel head must have advanced past the close before cancelling)",
            revived_state.balance_state.state_version, close_intent.final_state_version
        ));
    }
    // hunt-3 H4-09 (c), before the heavy proof: the Manager admits a cancel only for a revived
    // version strictly above every version a cancel already revived (`CancelCloseReplay`). Any
    // earlier cancel raises that floor, also one sent by another party with this very head, and a
    // proof for a head at or below it can never be admitted.
    let cancel_floor = parse_u64_quantity(
        &cast_call(&rpc, &manager, "highestCancelledRevivedStateVersion()", &[]),
        "highestCancelledRevivedStateVersion",
    );
    if revived_state.balance_state.state_version <= cancel_floor {
        eprintln!(
            "close-timing-refusal: {}",
            serde_json::json!({
                "code": "CancelCloseReplay",
                "retryAt": null,
                "observedAt": null,
                "waitSecs": null,
            })
        );
        die(format!(
            "cancelClose not sent: head state_version {} is not above the Manager's cancel floor \
             {cancel_floor} (CancelCloseReplay); a cancel with this head can never be admitted. \
             Nothing was proved or signed.",
            revived_state.balance_state.state_version
        ));
    }

    // A proof this command already saved for exactly this (pending close, revived head) pair is
    // reused: a run that stopped at `CancelTooEarly` must not prove again when it comes back.
    let saved_for_this_cancel = fs::read_to_string(CANCEL_CLOSE_FILE)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .is_some_and(|saved| {
            saved["close_intent_digest"].as_str() == Some(pending_digest.to_string().as_str())
                && saved["revived_channel_state_digest"].as_str()
                    == Some(revived_state.digest.to_string().as_str())
                && saved["revived_state_version"].as_u64()
                    == Some(revived_state.balance_state.state_version)
        })
        && Path::new(CANCEL_CLOSE_MLE_FILE).is_file();
    if saved_for_this_cancel {
        eprintln!(
            "[cancel-close] reusing the saved cancel proof ({CANCEL_CLOSE_FILE} + {CANCEL_CLOSE_MLE_FILE}) for close_intent_digest {}",
            pending_digest.to_hex()
        );
    } else {
        eprintln!(
            "[cancel-close] building cancel witness (member_count={member_count}, revived v{} > close v{}) + proving + MLE (HEAVY)…",
            revived_state.balance_state.state_version, close_intent.final_state_version
        );
        let prover = CancelCloseProver::new();
        let falcon_artifact =
            cache_falcon_aggregate(prover.falcon_context(), &record, &revived_state)
                .unwrap_or_else(|e| die(format!("Falcon aggregate cache: {e}")));
        let witness = prover
            .build_full_witness_from_aggregate(
                &record,
                &revived_state,
                &falcon_artifact,
                &close_intent,
            )
            .unwrap_or_else(|e| die(format!("build cancel-close witness: {}", e.0)));
        let cancel_proof = prover
            .prove(&witness)
            .unwrap_or_else(|e| die(format!("cancel-close proof: {}", e.0)));
        let mle_json = prover
            .prove_mle(&cancel_proof)
            .unwrap_or_else(|e| die(format!("cancel-close MLE: {}", e.0)));

        let pi_limbs = cancel_proof.public_inputs[..CANCEL_CLOSE_PUBLIC_INPUTS_LEN].to_u64_vec();
        let pis = CancelClosePublicInputs::from_u64_slice(&pi_limbs)
            .unwrap_or_else(|e| die(format!("decode cancel-close PIs: {e:?}")));
        if pis.close_intent_digest != pending_digest {
            die(format!(
                "cancel-close: the close pending on L1 ({}) is not the close this proof binds \
                 ({}); the Manager would revert CloseIntentDigestMismatch",
                pending_digest.to_hex(),
                pis.close_intent_digest.to_hex()
            ));
        }
        let member_pk_gs: Vec<String> = witness
            .member_auth
            .iter()
            .map(|a| a.pk_g.to_string())
            .collect();
        let descriptor = CancelCloseDescriptor {
            channel_id: pis.channel_id.channel_id(),
            close_intent_digest: pis.close_intent_digest.to_string(),
            member_set_commitment: pis.member_set_commitment.to_string(),
            revived_state_version: pis.revived_state_version,
            revived_channel_state_digest: pis.revived_channel_state_digest.to_string(),
            member_pk_gs,
        };

        fs::write(CANCEL_CLOSE_MLE_FILE, &mle_json)
            .unwrap_or_else(|e| die(format!("write {CANCEL_CLOSE_MLE_FILE}: {e}")));
        write_json(CANCEL_CLOSE_FILE, &descriptor);
        println!(
            "[cancel-close] wrote {CANCEL_CLOSE_FILE} + {CANCEL_CLOSE_MLE_FILE} (close_intent_digest {})",
            pis.close_intent_digest.to_hex()
        );
    }

    // The proof took time: read the Manager again, at the latest block, right before signing. A
    // refusal here costs nothing on L1; the saved proof is submitted by the next run.
    let (timing, pending_now) = read_close_timing(&rpc, &manager);
    if pending_now != Some(pending_digest) {
        die(format!(
            "cancel-close: the pending close changed while proving (was {}, now {}); nothing sent",
            pending_digest.to_hex(),
            pending_now.map_or("none".to_string(), |digest| digest.to_hex())
        ));
    }
    if let Some(refusal) = timing.cancel_close_refusal() {
        die_close_timing("cancelClose", &refusal);
    }

    // ── On-chain: cancelClose (large struct calldata → forge step). ──
    let data_dir = contracts_dir.join("test/data");
    fs::copy(
        CANCEL_CLOSE_FILE,
        data_dir.join("sepolia_cancel_close.json"),
    )
    .unwrap_or_else(|e| die(format!("stage cancel_close.json: {e}")));
    fs::copy(
        CANCEL_CLOSE_MLE_FILE,
        data_dir.join("sepolia_cancel_close_mle.json"),
    )
    .unwrap_or_else(|e| die(format!("stage cancel_close_mle.json: {e}")));
    let sv = std::env::var("CANCEL_SV").unwrap_or_default();
    eprintln!("[cancel-close] cancelClose via forge RunClose step…");
    broadcast_run_close_step(
        &contracts_dir,
        &rpc,
        l1_signer.get(),
        ("cancelCloseStep()", "cancelClose"),
        &[("MANAGER", manager.as_str()), ("SV", sv.as_str())],
        "forge cancelClose step failed (set CANCEL_SV to the settlement verifier; ensure the cancel-close VK is initialized and a close is pending)",
    );
    println!("[cancel-close] cancelClose submitted on-chain; channel status restored to Active.");
    // Immunefi #105667: the cancel opened a thaw. It exists so the block the freeze withheld can
    // post; no close can be requested before it ends.
    let (after, _) = read_close_timing(&rpc, &manager);
    if after.close_thaw_until != 0 {
        println!(
            "[cancel-close] channel thawed until L1 time {} ({} s from L1 time {}): the block \
             producer must post the withheld block before then, and requestClose reverts \
             ChannelThawing until then.",
            after.close_thaw_until,
            after.close_thaw_until.saturating_sub(after.block_timestamp),
            after.block_timestamp
        );
    }
}

/// Late-incoming recipient binding (the wallet half of `claimLateIncoming`). Usage:
///   channel_member late-incoming-binding <descriptor.json> <close_intent_digest>
///       <finalized_balance_state_h1> <out.json> [signed_head_digest]
///
/// `descriptor.json` is the sender's `InterChannelTransferDescriptor` of a payment to this
/// channel that no signed state imported before the close. `close_intent_digest` and
/// `finalized_balance_state_h1` are the closed head as L1 has it (the materializer's
/// `materializedChannelExit(channel)` and the Manager's `finalizedBalanceStateH1()`, read at a
/// finalized block by the caller). Writes a `LateRecipientBindingArtifact` to `out.json` for the
/// holder of the channel's private base state (`livePrepareLateIncoming`) and prints one JSON
/// line describing it. Nothing is signed or sent.
///
/// SECURITY (Immunefi #105082): WHICH HEAD IS OPENED. The payee is the Regev key the sender
/// wrote into the tx leaf. If the closed head has an active slot with that key digest, the
/// binding opens the closed head. Otherwise it opens an archived N-of-N signed head of this
/// channel that has it (`.signed-heads/`, every signature re-verified), and a signed-head proof
/// is attached; `signed_head_digest` pins that head instead of taking the newest. A closed head
/// this host does not hold, an archive without the payee's head, and heads that disagree on the
/// payee's slot or exit address are fatal: nothing is guessed. The payout address is the exit
/// address the opened head signed for the slot, never an argument.
///
/// This command needs the payee's Regev SECRET key, so it serves the slots this host can derive
/// (`claim_keys_for_slot`). The key is used for the key binding over the wallet's own public key
/// only; the sender's delta is never decrypted (Immunefi #104981).
fn cmd_late_incoming_binding(args: &[String]) {
    const USAGE: &str = "late-incoming-binding needs <descriptor.json> <close_intent_digest> \
                         <finalized_balance_state_h1> <out.json> [signed_head_digest]";
    let word = |index: usize, what: &str| -> Bytes32 {
        let raw = args.get(index).unwrap_or_else(|| die(USAGE));
        Bytes32::from_hex(raw).unwrap_or_else(|e| die(format!("parse {what} {raw:?}: {e:?}")))
    };
    let descriptor_path = args.get(1).unwrap_or_else(|| die(USAGE));
    let close_intent_digest = word(2, "close_intent_digest");
    let closed_head_h1 = word(3, "finalized_balance_state_h1");
    let out_path = args.get(4).unwrap_or_else(|| die(USAGE));
    let named_head = args.get(5).map(|_| word(5, "signed_head_digest"));

    let st = load_state();
    let channel_id = st.snapshot.record.channel_id;
    let descriptor: InterChannelTransferDescriptor = read_json(descriptor_path);
    if descriptor.destination_channel_id != channel_id
        || descriptor.inter_channel_tx.destination_channel_id != channel_id
    {
        die(format!(
            "late-incoming-binding: the descriptor pays channel {}, this is channel {}",
            descriptor.destination_channel_id.as_u64(),
            channel_id.as_u64()
        ));
    }
    // The payee: the key digest in the receiver wing of the tx leaf (public data).
    let mut wings = descriptor
        .inter_channel_tx
        .receiver_deltas
        .iter()
        .filter(|delta| delta.receiver_pk_g == descriptor.receiver_pk_g);
    let payee_key_digest = match (wings.next(), wings.next()) {
        (Some(wing), None) => wing.receiver_regev_pk_digest,
        _ => die(
            "late-incoming-binding: the descriptor's tx does not carry exactly one receiver \
             delta for its receiver_pk_g",
        ),
    };

    // This host's signed heads: the archive, plus the current head when it is completely signed
    // (a state file older than the archive may not have archived it).
    let mut heads = archived_signed_heads_at(&st, Path::new("."));
    let current = &st.snapshot.state;
    if current.member_signatures.len() == st.snapshot.record.member_count as usize
        && !heads.iter().any(|head| head.state.digest == current.digest)
    {
        heads.push(ArchivedSignedHead {
            record: st.snapshot.record.clone(),
            state: current.clone(),
        });
    }
    // The closed head is fixed by L1's H1; only its Balance state (the H1 preimage) is used, so
    // it may also come from a retained exit-kit envelope: a posted-head close (Immunefi #104962)
    // ends on a head this host holds without every co-signer's signature.
    let closed_head = heads
        .iter()
        .find(|head| head.state.balance_state.h1() == closed_head_h1)
        .map(|head| head.state.balance_state.clone())
        .or_else(|| {
            archived_signer_exit_kit_envelopes_at(&st, Path::new("."))
                .unwrap_or_else(|e| die(format!("late-incoming-binding: {e}")))
                .into_iter()
                .find(|envelope| envelope.head.balance_state.h1() == closed_head_h1)
                .map(|envelope| envelope.head.balance_state)
        })
        .unwrap_or_else(|| {
            die(format!(
                "late-incoming-binding: none of this host's {} signed head(s) or retained exit \
                 kits of channel {} has Balance-state H1 {closed_head_h1}. The head the channel \
                 closed on is missing from {SIGNED_HEAD_ARCHIVE_DIR}/; without it the closed \
                 head cannot be told apart from a signed head, so nothing is proved.",
                heads.len(),
                channel_id.as_u64()
            ))
        });
    let choice = select_late_recipient_head(&closed_head, payee_key_digest, &heads, named_head)
        .unwrap_or_else(|e| die(e.0));
    let slot = choice.slot();
    let recipient = choice.recipient();
    match &choice {
        LateRecipientHead::Closed { .. } => eprintln!(
            "[late-incoming-binding] slot {slot} is in the closed head (v{}): closed-head claim",
            closed_head.state_version
        ),
        LateRecipientHead::Signed { head, .. } => eprintln!(
            "[late-incoming-binding] the closed head (v{}) has no slot for this payee; opening \
             signed head {} (v{}), slot {slot}",
            closed_head.state_version, head.state.digest, head.state.balance_state.state_version
        ),
    }
    // Same identity gate as `claim`: the key this host derives must be the one the opened head's
    // slot leaf commits.
    let keys = claim_keys_for_slot(
        "late-incoming-binding",
        &st.controlled,
        choice.balance_state(),
        slot as u32,
    );
    if keys.pk_g() != descriptor.receiver_pk_g {
        die(format!(
            "late-incoming-binding: the descriptor names receiver {}, slot {slot}'s identity is {}",
            descriptor.receiver_pk_g,
            keys.pk_g()
        ));
    }

    eprintln!("[late-incoming-binding] proving the recipient binding (HEAVY)…");
    let prover = LateRecipientBindingProver::new();
    let aggregate = match &choice {
        LateRecipientHead::Closed { .. } => None,
        LateRecipientHead::Signed { head, .. } => Some(
            cache_falcon_aggregate(prover.falcon_context(), &head.record, &head.state)
                .unwrap_or_else(|e| die(format!("Falcon aggregate cache: {e}"))),
        ),
    };
    let artifact = prover
        .prove(
            &choice,
            aggregate.as_ref(),
            &keys.regev_pk,
            &keys.regev_sk,
            keys.pk_g(),
            close_intent_digest,
            &descriptor,
        )
        .unwrap_or_else(|e| die(format!("late recipient binding: {}", e.0)));
    write_private_json_at(Path::new(out_path), &artifact);
    println!(
        "{}",
        serde_json::json!({
            "recipientHead": if artifact.signed_head.is_some() { "signedHead" } else { "closedHead" },
            "channelId": channel_id.as_u64(),
            "slot": slot,
            "recipient": recipient.to_hex(),
            "headBalanceStateH1": artifact.head_balance_state_h1,
            "signedHeadDigest": artifact.signed_head.as_ref().map(|head| head.state_digest),
            "signedHeadMemberSetCommitment":
                artifact.signed_head.as_ref().map(|head| head.member_set_commitment),
            "incomingTxHash": artifact.incoming_tx_hash,
            "artifact": out_path,
        })
    );
}

/// A-3 H-2 §3.5.5 (A34): claim a late inter-channel delta that landed on THIS (now CLOSED) channel
/// after finalization. Builds the REAL post-close-claim MLE/WHIR proof via `PostCloseClaimProver`
/// (the receiver verifies the sender's E-2 proof over the persisted source descriptor, only then
/// proves the decryption of its delta to the descriptor's public amount, and
/// the circuit proves the tx's inclusion in the finalized settled-tx accumulator), submits
/// `submitPostCloseClaim(claim, proof)` via the forge step, then pulls the credit
/// (`claimWithdrawalCredit`). Usage:
///   channel_member post-close-claim <manager_addr> <receiver_slot> <incoming_tx_index> [rpc_url]
/// env: CLAIM_RECIPIENT (the member's registered L1 address; also the claimWithdrawalCredit
/// caller),      POST_CLOSE_SOURCE_TX (path to the persisted source InterChannelTransferDescriptor
/// JSON;      default `inter_descriptor.json`).
/// The finalized close digest is read from `close_intent_full.json` (persisted by `close`), so no
/// close-metadata re-derivation is needed (and no env-var footgun).
fn cmd_post_close_claim(args: &[String]) {
    let manager = args.get(1).cloned().unwrap_or_else(|| {
        die("post-close-claim needs <manager_addr> <receiver_slot> <incoming_tx_index> [rpc_url]")
    });
    let receiver_slot: u32 = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| die("post-close-claim needs <receiver_slot>"));
    let incoming_tx_index: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or_else(|| {
        die("post-close-claim needs <incoming_tx_index> (leaf index in the settled-tx accumulator)")
    });
    let rpc = args
        .get(4)
        .cloned()
        .unwrap_or_else(|| "http://localhost:8545".to_string());
    require_active_settlement_binding(&rpc, &manager, None, None);
    let recipient = claim_recipient_from_env();
    let l1_signer = LazyL1Signer::new(&rpc);
    // F4: resolve + validate the contracts checkout BEFORE the heavy post-close-claim proof (see
    // `require_contracts_dir`).
    let contracts_dir = require_contracts_dir("post-close-claim", &["script/RunClose.s.sol"]);

    // The CLOSED channel's finalized state + its settled-tx accumulator (the inclusion anchor).
    let st = load_state();
    let final_balance_state = st.snapshot.state.balance_state.clone();
    let accumulator = st.snapshot.settled_tx_accumulator.clone();

    // The finalized close's digest — read from the EXACT pending `CloseIntent` persisted by `close`
    // (`close_intent_full.json`), the SAME lossless source `cancel-close` uses, so the proof's
    // `close_intent_digest` PI equals on-chain `finalizedCloseIntentDigest`. (No metadata
    // re-derivation footgun: the close constructor now has one canonical representation.)
    let close_intent: CloseIntent = read_json(CLOSE_INTENT_FULL_FILE);
    let close_intent_digest = close_intent.signing_digest();

    // The late inter-channel transfer that delivered the receiver's delta. The wallet persists the
    // source `InterChannelTransferDescriptor` (its `inter_channel_tx` carries the receiver deltas).
    let source_path = std::env::var("POST_CLOSE_SOURCE_TX")
        .unwrap_or_else(|_| "inter_descriptor.json".to_string());
    // SECURITY (Immunefi #104981): the WHOLE descriptor goes to the builder, not just its
    // `inter_channel_tx`. The builder takes the claim amount from the descriptor's public amount
    // and verifies the sender's E-2 proof for (this delta, this amount, this slot's key) before
    // the slot's secret key touches the delta; a descriptor without a valid E-2 proof is refused
    // with one fixed error and is never decrypted.
    let source_desc: InterChannelTransferDescriptor = read_json(&source_path);

    // F8: same identity gate as `claim` — the receiver's key must be the one the signed slot leaf
    // commits, or this command refuses instead of proving for the wrong identity.
    let keys = claim_keys_for_slot(
        "post-close-claim",
        &st.controlled,
        &final_balance_state,
        receiver_slot,
    );
    let receiver_pk_g = keys.pk_g();
    // B-1b: the payout address is the signed per-slot exit address. `PostCloseClaimWitness` already
    // rejects a mismatch (RecipientMismatch); this only moves that certain failure ahead of the
    // proof.
    let leaf_recipient = final_balance_state.recipients[receiver_slot as usize];
    if recipient != leaf_recipient {
        die(format!(
            "post-close-claim: CLAIM_RECIPIENT {} is not slot {receiver_slot}'s signed exit \
             address {}. Fail-closed BEFORE proving.",
            recipient.to_hex(),
            leaf_recipient.to_hex()
        ));
    }

    eprintln!(
        "[post-close-claim] building claim for slot {receiver_slot} (tx index {incoming_tx_index}) + proving + MLE (HEAVY)…"
    );
    let prover = PostCloseClaimProver::new();
    let witness = prover
        .build_full_witness(
            &final_balance_state,
            receiver_slot as usize,
            &keys.regev_pk,
            &keys.regev_sk,
            receiver_pk_g,
            recipient,
            close_intent_digest,
            &source_desc,
            &accumulator,
            incoming_tx_index,
            RegevSecurityLevel::Production,
        )
        .unwrap_or_else(|e| die(format!("build post-close claim: {}", e.0)));
    let proof = prover
        .prove(&witness)
        .unwrap_or_else(|e| die(format!("post-close claim proof: {}", e.0)));
    let mle_json = prover
        .prove_mle(&proof)
        .unwrap_or_else(|e| die(format!("post-close claim MLE: {}", e.0)));

    let pi_limbs = proof.public_inputs[..POST_CLOSE_CLAIM_PUBLIC_INPUTS_LEN].to_u64_vec();
    let pis = PostCloseClaimPublicInputs::from_u64_slice(&pi_limbs)
        .unwrap_or_else(|e| die(format!("decode post-close-claim PIs: {e:?}")));
    let descriptor = PostCloseClaimDescriptor {
        receiver_channel_id: pis.receiver_channel_id.channel_id(),
        close_intent_digest: pis.close_intent_digest.to_string(),
        incoming_tx_hash: pis.incoming_tx_hash.to_string(),
        receiver_pk_g: pis.receiver_pk_g.to_string(),
        // Emit as 0x-hex so the forge `vm.parseJsonAddress` matches the tested claim path.
        recipient: pis.recipient.to_hex(),
        shared_native_nullifier: pis.shared_native_nullifier.to_string(),
        amount: pis.amount,
        token_index: pis.token_index,
    };

    fs::write(POST_CLOSE_CLAIM_MLE_FILE, &mle_json)
        .unwrap_or_else(|e| die(format!("write {POST_CLOSE_CLAIM_MLE_FILE}: {e}")));
    write_json(POST_CLOSE_CLAIM_FILE, &descriptor);
    println!(
        "[post-close-claim] wrote {POST_CLOSE_CLAIM_FILE} + {POST_CLOSE_CLAIM_MLE_FILE} (amount {})",
        pis.amount
    );

    // ── On-chain: submitPostCloseClaim (large struct calldata → forge step), then pull credit. ──
    let data_dir = contracts_dir.join("test/data");
    fs::copy(
        POST_CLOSE_CLAIM_FILE,
        data_dir.join("sepolia_post_close_claim.json"),
    )
    .unwrap_or_else(|e| die(format!("stage post_close_claim.json: {e}")));
    fs::copy(
        POST_CLOSE_CLAIM_MLE_FILE,
        data_dir.join("sepolia_post_close_claim_mle.json"),
    )
    .unwrap_or_else(|e| die(format!("stage post_close_claim_mle.json: {e}")));
    eprintln!("[post-close-claim] submitPostCloseClaim via forge RunClose step…");
    broadcast_run_close_step(
        &contracts_dir,
        &rpc,
        l1_signer.get(),
        ("submitPostCloseClaimStep()", "submitPostCloseClaim"),
        &[("MANAGER", manager.as_str())],
        "forge submitPostCloseClaim step failed (ensure the post-close-claim VK is initialized and the channel is finalized)",
    );
    let recipient_hex = recipient.to_hex();
    eprintln!(
        "[post-close-claim] claimWithdrawalCredit({}) exact payout (recipient {recipient_hex})…",
        pis.shared_native_nullifier
    );
    claim_withdrawal_credit_bound(
        &rpc,
        l1_signer.get(),
        &manager,
        pis.shared_native_nullifier,
        recipient,
        pis.token_index,
        pis.amount,
    );
    println!(
        "[post-close-claim] OK: recipient {recipient_hex} received native ETH (amount {}).",
        pis.amount
    );
}

/// `l1-call <rpc_url> <to>`: sign one call with the configured L1 signer, its calldata (hex) read
/// from stdin, send it, wait for its receipt and print the receipt as `cast receipt --json` does.
/// For proof-carrying calls made by the wallet server (a late-deposit claim): their calldata is
/// over Linux's 131,071-byte argument limit, so `cast send <to> <calldata>` cannot start there.
fn cmd_l1_call(args: &[String]) {
    use std::io::Read as _;
    let usage = "l1-call needs <rpc_url> <to>, with the calldata (hex) on stdin";
    let rpc = args.get(1).unwrap_or_else(|| die(usage));
    let to = args.get(2).unwrap_or_else(|| die(usage));
    let mut calldata = String::new();
    std::io::stdin()
        .read_to_string(&mut calldata)
        .unwrap_or_else(|e| die(format!("l1-call: read calldata from stdin: {e}")));
    let calldata = calldata.trim();
    if calldata.len() < 10 {
        die("l1-call: stdin holds no calldata (0x + selector + arguments)");
    }
    if let Err(error) = require_l1_call_selector(calldata) {
        die(error);
    }
    let chain_id = rpc_chain_id(rpc);
    let signer = L1Signer::for_chain_id(chain_id);
    let from = signer.address();
    let nonce = read_account_nonce(rpc, &from, "latest");
    let tx_hash = send_signed_call(
        rpc, &signer, chain_id, &from, to, calldata, 0, nonce, "l1-call",
    );
    wait_for_l1_receipt(rpc, &tx_hash, "l1-call");
    println!(
        "{}",
        cast(&["receipt", &tx_hash, "--json", "--async", "--rpc-url", rpc]).trim()
    );
}

#[cfg(test)]
#[path = "channel_member/full_withdrawal_journal_tests.rs"]
mod full_withdrawal_journal_tests;

fn cmd_withdraw(args: &[String]) {
    let manager = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| die("withdraw needs <manager_addr> [rpc_url]"));
    let rpc = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "http://localhost:8545".to_string());
    // F4: resolve + validate the contracts checkout FIRST. `withdraw` is the longest pipeline in
    // this binary (channel-withdrawal proof set, then 3 blob posts, then finalize) and it did not
    // touch the checkout until the `finalize` step near the end — so a path error used to cost the
    // entire proof AND leave real on-chain state half-advanced. See `require_contracts_dir`.
    let contracts_dir = require_contracts_dir(
        "withdraw",
        &["script/RunClose.s.sol", "script/PrepareProofDa.s.sol"],
    );
    // Rollup address: explicit ROLLUP env, else the backing record from `setup-backing`.
    let rollup = std::env::var("ROLLUP")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| backing_exists().then(|| load_backing().2.rollup))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| die("set ROLLUP=0x<rollup addr> (or run setup-backing first)"));
    require_active_settlement_binding(&rpc, &manager, None, Some(&rollup));
    // Resolve every local prerequisite before touching the network. Besides making diagnostics
    // deterministic, this keeps an unavailable RPC from hiding an unusable checkout or missing
    // rollup configuration before the expensive withdrawal proof path starts.
    let chain_id = rpc_chain_id(&rpc);
    full_withdrawal_release_gate(chain_id).unwrap_or_else(|error| die(error));
    let l1_signer = L1Signer::for_chain_id(chain_id);
    let channel_id = channel_id_env();

    // The depositor MUST be the EOA that sends `deposit()` (its address is folded into block 2's
    // hash). Pin it to the funding key's address so the on-chain msg.sender reproduces the proof.
    let depositor_hex = l1_signer.address();
    let depositor = Address::from_hex(&depositor_hex)
        .unwrap_or_else(|e| die(format!("parse depositor address: {e:?}")));
    let manager_addr = Address::from_hex(manager.trim())
        .unwrap_or_else(|e| die(format!("parse manager address {manager}: {e:?}")));

    // P5-B: INTEGRATED (a backed channel from `setup-backing`) vs STANDALONE (self-contained P4
    // path). Integrated binds the withdrawal to the channel's REAL co-signing members + REAL
    // deposit so ONE on-chain registration + deposit serves both the close and withdraw paths.
    // Standalone keeps the P4 behavior (self-generated registration + its own deposit,
    // env-tunable amounts).
    //
    // CORRECTED (deposit-import-threat-model.md §10.4): this comment used to claim "the deposit
    // was already made on-chain by `setup-backing`, so we do NOT deposit again here". That is
    // FALSE and was load-bearing for a security argument — `withdraw` ALWAYS makes its own
    // `deposit()` below (step 3), in integrated mode too. Its hash is now backfilled into
    // `backing_deposit_txs` so the import guard can recognise it.
    let integrated = backing_exists();
    let (deposit_amount, withdrawal_amount, deposit_salt, cli_members): (
        u64,
        u64,
        Option<Salt>,
        Option<Vec<MemberKeys>>,
    ) = if integrated {
        let backing = load_backing().2;
        let fund = backing.fund;
        let salt = backing.deposit_salt.unwrap_or_else(|| {
            die(
                "channel_backing.json has no deposit_salt — re-run `setup-backing` (P5-B needs it to \
                 reconstruct the deposit block that matches the on-chain deposit). Fail-closed.",
            )
        });
        // ACTIVE set = 3 members + delegate. Option B: `build_channel_withdrawal` registers the
        // COSIGNER slice only (delegate_count = 0), matching `export-reg-record`'s cosigner-only
        // deploy registration, so finalize matches.
        //
        // B-2 (RESOLVED, doc/tasks/b2-delegate-close-threat-model.md): an on-chain CLOSE of a
        // delegate-bearing channel still exposes its live `delegate_count` in the close PI, and the
        // Manager's registered count is now a FLOOR rather than an exact expected value, so the
        // mismatch is no longer a refusal. `export-reg-record` may (and does) keep emitting
        // `delegate_count = 0` — under Option B that is CORRECT by design, not a tolerated gap:
        // L1 registration is cosigners-only and the delegate half of the boundary is rooted in the
        // N-of-N cosigner signature over the H1 that limb 94 decommits.
        let members = cli_active_keys();
        eprintln!(
            "[withdraw] integrated: real members + delegate + real deposit (fund {fund}); withdraw \
             makes the deposit in standalone fold order."
        );
        (fund, fund, Some(salt), Some(members))
    } else {
        let da: u64 = std::env::var("WD_DEPOSIT_AMOUNT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(10);
        let wa: u64 = std::env::var("WD_AMOUNT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(3);
        (da, wa, None, None)
    };
    if withdrawal_amount > deposit_amount {
        die(format!(
            "withdrawal amount {withdrawal_amount} exceeds deposit amount {deposit_amount}"
        ));
    }

    // Multitoken Phase 5b: optional ERC-20 settlement lane. WD_ERC20_TOKEN (registered base
    // token index) + WD_ERC20_AMOUNT (deposited == withdrawn amount) + WD_ERC20_TOKEN_ADDR (the
    // ERC-20 contract, for the on-chain approve + deposit calls). The lane adds a second deposit
    // to the deposit block and produces a second withdrawal chain paid to the manager via
    // `withdrawERC20` → `pullChannelTokenFunds`.
    let erc20_env: Option<(u32, u64, String)> = match (
        std::env::var("WD_ERC20_TOKEN").ok(),
        std::env::var("WD_ERC20_AMOUNT").ok(),
        std::env::var("WD_ERC20_TOKEN_ADDR").ok(),
    ) {
        (Some(t), Some(a), Some(addr)) => {
            let token_address = addr
                .parse::<Address>()
                .unwrap_or_else(|error| die(format!("bad WD_ERC20_TOKEN_ADDR: {error}")))
                .to_string();
            Some((
                t.parse().unwrap_or_else(|_| die("bad WD_ERC20_TOKEN")),
                a.parse().unwrap_or_else(|_| die("bad WD_ERC20_AMOUNT")),
                token_address,
            ))
        }
        (None, None, None) => None,
        _ => die("set ALL of WD_ERC20_TOKEN / WD_ERC20_AMOUNT / WD_ERC20_TOKEN_ADDR, or none"),
    };

    let operation_key = FullWithdrawalOperationKey {
        chain_id,
        rollup: rollup.to_ascii_lowercase(),
        manager: manager_addr.to_string().to_ascii_lowercase(),
        depositor: depositor_hex.to_ascii_lowercase(),
        channel_id,
        integrated,
        deposit_amount,
        withdrawal_amount,
        erc20_token_index: erc20_env.as_ref().map(|(token, _, _)| *token),
        erc20_amount: erc20_env.as_ref().map(|(_, amount, _)| *amount),
        erc20_token: erc20_env
            .as_ref()
            .map(|(_, _, address)| address.to_ascii_lowercase()),
    };
    let (operation_dir, operation_journal_path, mut operation_journal) =
        load_or_create_full_withdrawal_operation(operation_key);

    if operation_journal.artifacts.is_none() {
        // Only a PREPARED operation without any L1 mutation may invoke the randomized prover.
        // Once these exact bytes are manifested, every restart loads them from the stable semantic
        // operation slot and proof regeneration is impossible.
        eprintln!(
            "[withdraw] building channel-withdrawal proof set (channel {channel_id}, deposit \
             {deposit_amount}, withdraw {withdrawal_amount} → manager {manager}) — HEAVY…"
        );
        let params = ChannelWithdrawalParams {
            channel_id,
            deposit_amount,
            withdrawal_amount,
            depositor: Some(depositor),
            withdrawal_recipient: Some(manager_addr),
            deposit_salt,
            erc20_lane: erc20_env.as_ref().map(|(t, a, _)| Erc20LaneParams {
                token_index: *t,
                deposit_amount: *a,
                withdrawal_amount: *a,
                deposit_salt: None,
            }),
            burn_aux_data: None,
            // hunt-2 T1-7: the lifecycle's signing block is sealed for the Rollup this command
            // posts to: the chain id the RPC reports and the Rollup the active settlement
            // binding was verified against just above.
            deployment: intmax3_zkp::common::channel::deployment_digest(
                chain_id,
                Address::from_hex(rollup.trim())
                    .unwrap_or_else(|e| die(format!("parse rollup address {rollup}: {e:?}"))),
            ),
        };
        // SECURITY (hunt-3 H1 C2): the builder signs the lifecycle head with this directory's
        // member keys outside the signing choke point (`ledgered_state_signature_with`), so the
        // choke point's deployment rule is applied here: the word comes from this directory's
        // durable record, never from what an RPC answers.
        match channel_deployment() {
            Ok(recorded) if recorded == params.deployment => {}
            Ok(recorded) => die(format!(
                "withdraw: DEPLOYMENT REFUSAL: this channel directory signs for deployment \
                 {recorded}; the RPC's chain id and the bound Rollup name {}",
                params.deployment
            )),
            Err(error) => die(format!("withdraw: DEPLOYMENT REFUSAL: {error}")),
        }
        let built = build_channel_withdrawal(&params, cli_members.as_deref())
            .unwrap_or_else(|error| die(format!("build withdrawal: {error}")));

        // PrepareProofDa reads this exact staged MLE file.  No L1 action has happened yet, so a
        // crash anywhere in this preflight may safely rebuild; the manifest below is the boundary
        // after which rebuilding is forbidden.
        let data_dir = contracts_dir.join("test/data");
        fs::write(
            data_dir.join("sepolia_lifecycle_validity_mle.json"),
            &built.validity_mle_json,
        )
        .unwrap_or_else(|error| die(format!("stage validity MLE for proof DA: {error}")));
        let (prepared_proof_path, proof_da) = prepare_validity_proof_da(&contracts_dir);
        let proof_da_payload = fs::read(&prepared_proof_path)
            .unwrap_or_else(|error| die(format!("read canonical proof DA payload: {error}")));
        let proof_da_metadata_bytes =
            fs::read(Path::new(PROOF_DA_DIR).join(PROOF_DA_METADATA_FILE))
                .unwrap_or_else(|error| die(format!("read canonical proof DA metadata: {error}")));

        let lifecycle_value: serde_json::Value = serde_json::from_str(&built.lifecycle_json)
            .unwrap_or_else(|error| die(format!("parse generated lifecycle JSON: {error}")));
        let final_state_root = lifecycle_value["final_state_root"]
            .as_str()
            .unwrap_or_else(|| die("generated lifecycle has no final_state_root"))
            .to_string();
        let native_nullifier =
            payout_nullifier(built.payout_json.as_bytes(), "generated withdrawal payout");
        let erc20_nullifier = built
            .erc20_payout_json
            .as_ref()
            .map(|json| payout_nullifier(json.as_bytes(), "generated ERC-20 withdrawal payout"));
        let mut files = vec![
            persist_full_withdrawal_artifact(
                &operation_dir,
                "lifecycle.json",
                built.lifecycle_json.as_bytes(),
            ),
            persist_full_withdrawal_artifact(
                &operation_dir,
                "lifecycle_validity_mle.json",
                built.validity_mle_json.as_bytes(),
            ),
            persist_full_withdrawal_artifact(
                &operation_dir,
                "withdrawal_mle.json",
                built.withdrawal_mle_json.as_bytes(),
            ),
            persist_full_withdrawal_artifact(
                &operation_dir,
                "withdrawal_payout.json",
                built.payout_json.as_bytes(),
            ),
        ];
        match (&built.erc20_withdrawal_mle_json, &built.erc20_payout_json) {
            (Some(mle), Some(payout)) => {
                files.push(persist_full_withdrawal_artifact(
                    &operation_dir,
                    "erc20_withdrawal_mle.json",
                    mle.as_bytes(),
                ));
                files.push(persist_full_withdrawal_artifact(
                    &operation_dir,
                    "erc20_withdrawal_payout.json",
                    payout.as_bytes(),
                ));
            }
            (None, None) => {}
            _ => die("generated ERC-20 withdrawal artifact pair is incomplete"),
        }
        files.push(persist_full_withdrawal_artifact(
            &operation_dir,
            PROOF_DA_FILE,
            &proof_da_payload,
        ));
        files.push(persist_full_withdrawal_artifact(
            &operation_dir,
            PROOF_DA_METADATA_FILE,
            &proof_da_metadata_bytes,
        ));
        operation_journal.artifacts = Some(FullWithdrawalArtifactManifest {
            files,
            proof_da,
            final_state_root,
            native_withdrawal_nullifier: native_nullifier,
            erc20_withdrawal_nullifier: erc20_nullifier,
        });
        write_private_json_at(&operation_journal_path, &operation_journal);
    } else {
        eprintln!(
            "[withdraw] resuming the exact manifested proof artifacts from {} (no proof regeneration)",
            operation_dir.display()
        );
    }

    let persisted_artifacts = load_persisted_full_withdrawal_artifacts(
        &operation_dir,
        operation_journal
            .artifacts
            .as_ref()
            .unwrap_or_else(|| die("withdrawal artifact manifest disappeared")),
    );
    stage_persisted_full_withdrawal_artifacts(&persisted_artifacts, &contracts_dir);
    let proof_da_path = persisted_artifacts
        .proof_da_path
        .to_str()
        .unwrap_or_else(|| die("proof-DA output path is not valid UTF-8"))
        .to_string();
    let proof_da = persisted_artifacts.proof_da.clone();
    let proof_payload = persisted_artifacts.proof_da_payload.clone();
    let proof_length = u32::try_from(proof_da.proof_length)
        .unwrap_or_else(|_| die("canonical proof DA payload exceeds the uint32 protocol limit"));
    eprintln!(
        "[withdraw] canonical proof DA: {} bytes / {} blob(s) / {}",
        proof_da.proof_length, proof_da.blob_count, proof_da.proof_hash
    );

    let lc: serde_json::Value = serde_json::from_slice(&persisted_artifacts.lifecycle_json)
        .unwrap_or_else(|e| die(format!("parse lifecycle json: {e}")));
    let reg = &lc["registration"];
    let final_state_root = lc["final_state_root"]
        .as_str()
        .unwrap_or_else(|| die("final_state_root"));
    let proof_da_journal_path = operation_dir.join("proof-da-posts.json");
    let mut proof_da_journal = load_or_create_proof_da_post_journal(
        &proof_da_journal_path,
        chain_id,
        &rollup,
        &depositor_hex,
        &proof_da.proof_hash,
        proof_length,
        final_state_root,
        3,
    );

    // 1. registerChannel (one-time per channel; skip if already registered so re-runs are
    //    idempotent and the close-lifecycle path — where the channel is already registered —
    //    composes).
    let existing = cast(&[
        "call",
        &rollup,
        "channelMemberSetCommitment(uint32)(bytes32)",
        &channel_id.to_string(),
        "--rpc-url",
        &rpc,
    ]);
    let already_registered = existing
        .trim()
        .trim_start_matches("0x")
        .chars()
        .any(|c| c != '0');
    let expected_registration_commitment = lifecycle_registration_commitment(reg);
    let bp_slot = reg["bp_member_slot"]
        .as_u64()
        .unwrap_or_else(|| die("bp_member_slot"))
        .to_string();
    let expected_bp_pk_g = reg["member_pk_gs"]
        .as_array()
        .and_then(|values| values.get(bp_slot.parse::<usize>().unwrap_or(usize::MAX)))
        .and_then(|value| value.as_str())
        .unwrap_or_else(|| die("registration bp_member_slot does not select a member pk_g"));
    if already_registered {
        let observed_bp_slot = cast_call(
            &rpc,
            &rollup,
            "channelBpMemberSlot(uint32)(uint8)",
            &[&channel_id.to_string()],
        );
        let observed_bp_pk_g = cast_call(
            &rpc,
            &rollup,
            "channelBpPkG(uint32)(bytes32)",
            &[&channel_id.to_string()],
        );
        if !same_hex_value(existing.trim(), &expected_registration_commitment)
            || observed_bp_slot.trim() != bp_slot
            || !same_hex_value(&observed_bp_pk_g, expected_bp_pk_g)
        {
            die(format!(
                "channel {channel_id} is already registered with a different member set/BP identity; refusing to post or deposit against it"
            ));
        }
        eprintln!("[withdraw] channel {channel_id} exact registration already exists — reconciled");
    } else {
        eprintln!("[withdraw] registerChannel({channel_id})…");
        let pk_gs = json_str_array(&reg["member_pk_gs"]);
        let pk_bs = json_str_array(&reg["member_pk_bs"]);
        let regev = json_str_array(&reg["regev_pk_digests"]);
        let recipients = json_str_array(&reg["recipients"]);
        let registration_calldata = cast(&[
            "calldata",
            "registerChannel(uint32,uint8,uint8,bytes32[],bytes32[],bytes32[],address[])",
            &channel_id.to_string(),
            &bp_slot,
            "0",
            &pk_gs,
            &pk_bs,
            &regev,
            &recipients,
        ]);
        execute_full_withdrawal_call(
            &rpc,
            chain_id,
            &l1_signer,
            &operation_journal_path,
            &mut operation_journal,
            "register-channel",
            &rollup,
            registration_calldata.trim(),
            0,
        );
        let observed = cast_call(
            &rpc,
            &rollup,
            "channelMemberSetCommitment(uint32)(bytes32)",
            &[&channel_id.to_string()],
        );
        if !same_hex_value(&observed, &expected_registration_commitment) {
            die(
                "registerChannel receipt finalized but exact member-set commitment read-back failed",
            );
        }
    }

    // 2. Registration block.
    let (_registration_submission, _) = post_block_round(
        &rollup,
        &lc,
        0,
        &l1_signer,
        &rpc,
        &proof_da_path,
        &proof_payload,
        &proof_da.proof_hash,
        proof_length,
        &proof_da_journal_path,
        &mut proof_da_journal,
        false,
    );

    // 3. Deposit (P5-B option B: `withdraw` ALWAYS makes the deposit here, between the registration
    //    block and the deposit block — the standalone fold order the withdrawal proof models. In
    //    integrated mode `setup-backing` deliberately deferred the on-chain deposit to this point,
    //    so there is no earlier pending deposit to pollute the registration block. Sent BY the
    //    depositor key (== the proved depositor), escrowing real native into the rollup.)
    {
        let dep = &lc["deposit"];
        let dep_recipient = dep["recipient"]
            .as_str()
            .unwrap_or_else(|| die("deposit.recipient"));
        let dep_token = u32::try_from(
            dep["token_index"]
                .as_u64()
                .unwrap_or_else(|| die("deposit.token_index")),
        )
        .unwrap_or_else(|_| die("deposit.token_index exceeds u32"));
        let dep_amount_text = dep["amount"]
            .as_str()
            .unwrap_or_else(|| die("deposit.amount"));
        let dep_amount = dep_amount_text
            .parse::<u64>()
            .unwrap_or_else(|error| die(format!("parse deposit.amount: {error}")));
        let dep_aux = dep["aux_data"]
            .as_str()
            .unwrap_or_else(|| die("deposit.aux_data"));
        eprintln!(
            "[withdraw] deposit{{value: {dep_amount}}}(recipient,…) as depositor {depositor_hex}…"
        );
        let deposit_calldata = cast(&[
            "calldata",
            "deposit(bytes32,uint32,uint256,bytes32)",
            dep_recipient,
            &dep_token.to_string(),
            dep_amount_text,
            dep_aux,
        ]);
        let deposit_confirmation = execute_full_withdrawal_call(
            &rpc,
            chain_id,
            &l1_signer,
            &operation_journal_path,
            &mut operation_journal,
            "deposit-native",
            &rollup,
            deposit_calldata.trim(),
            dep_amount,
        );
        let deposit_recipient = dep_recipient
            .parse::<Bytes32>()
            .unwrap_or_else(|error| die(format!("parse deposit recipient: {error}")));
        let observed = fetch_onchain_deposit(
            &rpc,
            &deposit_confirmation.transaction_hash,
            &rollup,
            deposit_recipient,
            Some(1),
        );
        let expected_aux = dep_aux
            .parse::<Bytes32>()
            .unwrap_or_else(|error| die(format!("parse deposit aux data: {error}")));
        if observed.chain_id != chain_id
            || observed.depositor != depositor
            || observed.token_index != dep_token
            || observed.amount != dep_amount
            || observed.aux_data != expected_aux
        {
            die("canonical native Deposited event differs from the manifested lifecycle");
        }
        // SECURITY (§10.4 Finding B): capture and PERSIST this hash before doing anything else.
        // It is a real `Deposited` log from this rollup to the channel's own `deposit_recipient`,
        // so it passes every check on the import path; only the backing-deposit guard can refuse
        // it, and the guard can only refuse what it has been told about. In STANDALONE mode there
        // is no backing file to record into (and no import path either, since
        // `cosign-l1-deposit-import` requires the backing).
        if integrated {
            record_backing_deposit_tx(&deposit_confirmation.transaction_hash);
        }

        // Multitoken Phase 5b: the ERC-20 lane's deposit — SECOND in the block, matching the
        // proof's fold order. `deposit()`'s ERC-20 branch pulls via transferFrom (balanceOf-delta
        // checked on-chain, TM-4), so approve first; no --value.
        if let Some((_, _, token_addr)) = &erc20_env {
            let dep2 = &lc["deposit_erc20"];
            let dep2_recipient = dep2["recipient"]
                .as_str()
                .unwrap_or_else(|| die("deposit_erc20.recipient"));
            let dep2_token = u32::try_from(
                dep2["token_index"]
                    .as_u64()
                    .unwrap_or_else(|| die("deposit_erc20.token_index")),
            )
            .unwrap_or_else(|_| die("deposit_erc20.token_index exceeds u32"));
            let dep2_amount_text = dep2["amount"]
                .as_str()
                .unwrap_or_else(|| die("deposit_erc20.amount"));
            let dep2_amount = dep2_amount_text
                .parse::<u64>()
                .unwrap_or_else(|error| die(format!("parse deposit_erc20.amount: {error}")));
            let dep2_aux = dep2["aux_data"]
                .as_str()
                .unwrap_or_else(|| die("deposit_erc20.aux_data"));
            eprintln!(
                "[withdraw] approve + ERC-20 deposit (token {dep2_token}, amount {dep2_amount}) as \
                 depositor {depositor_hex}…"
            );
            let approval_calldata = cast(&[
                "calldata",
                "approve(address,uint256)",
                &rollup,
                dep2_amount_text,
            ]);
            execute_full_withdrawal_call(
                &rpc,
                chain_id,
                &l1_signer,
                &operation_journal_path,
                &mut operation_journal,
                "approve-erc20-deposit",
                token_addr,
                approval_calldata.trim(),
                0,
            );
            let erc20_deposit_calldata = cast(&[
                "calldata",
                "deposit(bytes32,uint32,uint256,bytes32)",
                dep2_recipient,
                &dep2_token.to_string(),
                dep2_amount_text,
                dep2_aux,
            ]);
            let erc20_deposit_confirmation = execute_full_withdrawal_call(
                &rpc,
                chain_id,
                &l1_signer,
                &operation_journal_path,
                &mut operation_journal,
                "deposit-erc20",
                &rollup,
                erc20_deposit_calldata.trim(),
                0,
            );
            let observed = fetch_onchain_deposit(
                &rpc,
                &erc20_deposit_confirmation.transaction_hash,
                &rollup,
                dep2_recipient.parse::<Bytes32>().unwrap_or_else(|error| {
                    die(format!("parse ERC-20 deposit recipient: {error}"))
                }),
                Some(1),
            );
            if observed.chain_id != chain_id
                || observed.depositor != depositor
                || observed.token_index != dep2_token
                || observed.amount != dep2_amount
                || observed.aux_data
                    != dep2_aux.parse::<Bytes32>().unwrap_or_else(|error| {
                        die(format!("parse ERC-20 deposit aux data: {error}"))
                    })
            {
                die("canonical ERC-20 Deposited event differs from the manifested lifecycle");
            }
            // SECURITY: the ERC-20 lane's deposit is recorded for the SAME reason as the native
            // one — its value is already spoken for by the withdrawal proof, so importing it into
            // the channel balance would credit value twice against one escrow.
            if integrated {
                record_backing_deposit_tx(&erc20_deposit_confirmation.transaction_hash);
            }
        }
    }

    // 4. Deposit block, then 5. Withdrawal block.
    let (_deposit_submission, _) = post_block_round(
        &rollup,
        &lc,
        1,
        &l1_signer,
        &rpc,
        &proof_da_path,
        &proof_payload,
        &proof_da.proof_hash,
        proof_length,
        &proof_da_journal_path,
        &mut proof_da_journal,
        false,
    );
    let (final_sub, final_blob_sidecars) = post_block_round(
        &rollup,
        &lc,
        2,
        &l1_signer,
        &rpc,
        &proof_da_path,
        &proof_payload,
        &proof_da.proof_hash,
        proof_length,
        &proof_da_journal_path,
        &mut proof_da_journal,
        false,
    );

    // 6. Split proof-DA attestation and MLE finalization.  Each call has its own durable intent and
    // canonical finalized receipt; combining the ~22M KZG opening with the ~11M MLE verification
    // in one transaction exceeds the supported Ethereum block gas budget.
    let final_submission_id = parse_u64_quantity(&final_sub, "final submission id");
    let final_post_block = proof_da_journal
        .rounds
        .get(2)
        .and_then(|round| round.receipt_block_number)
        .unwrap_or_else(|| die("final proof-DA post has no canonical receipt block"));
    eprintln!("[withdraw] attest proof DA for submission {final_sub}…");
    let attest_intent = prepare_run_close_full_withdrawal_step(
        &contracts_dir,
        &rpc,
        chain_id,
        &l1_signer,
        &operation_journal_path,
        &mut operation_journal,
        "attest-proof-data",
        "attestProofDataStep()",
        &rollup,
        &[
            ("ROLLUP", &rollup),
            ("SUB_ID", &final_sub),
            ("BLOB_SIDECARS", &final_blob_sidecars),
        ],
        Some(final_post_block),
    );
    let (kzg, submission_commitment, proof_already_attested) = proof_data_attestation_state(
        &rpc,
        &rollup,
        final_submission_id,
        &proof_da.proof_hash,
        proof_length,
        None,
    );
    let attestation_confirmation = if attest_intent.confirmation.is_some() {
        execute_full_withdrawal_call(
            &rpc,
            chain_id,
            &l1_signer,
            &operation_journal_path,
            &mut operation_journal,
            "attest-proof-data",
            &attest_intent.target,
            &attest_intent.calldata,
            attest_intent.value,
        )
    } else if attest_intent.external_completion.is_some() || proof_already_attested {
        reconcile_external_full_withdrawal_effect(
            &rpc,
            chain_id,
            &operation_journal_path,
            &mut operation_journal,
            "attest-proof-data",
            &kzg,
            &FullWithdrawalEventExpectation::ProofDataAttested {
                rollup: rollup.clone(),
                submission_id: final_submission_id,
                submission_commitment,
                proof_hash: proof_da.proof_hash.clone(),
                proof_length,
            },
        )
        .unwrap_or_else(|| {
            die(
                "the exact proof-DA attestation is visible but its event is not yet covered by the durable L1 head; retry after finality",
            )
        })
    } else {
        execute_full_withdrawal_call(
            &rpc,
            chain_id,
            &l1_signer,
            &operation_journal_path,
            &mut operation_journal,
            "attest-proof-data",
            &attest_intent.target,
            &attest_intent.calldata,
            attest_intent.value,
        )
    };
    let (_, _, attested_at_receipt) = proof_data_attestation_state(
        &rpc,
        &rollup,
        final_submission_id,
        &proof_da.proof_hash,
        proof_length,
        Some(attestation_confirmation.block_number),
    );
    if !attested_at_receipt {
        die(
            "canonical proof-DA attestation receipt did not authenticate the manifested proof bytes",
        );
    }

    eprintln!("[withdraw] finalize submission {final_sub} (real validity MLE)…");
    let finalize_intent = prepare_run_close_full_withdrawal_step(
        &contracts_dir,
        &rpc,
        chain_id,
        &l1_signer,
        &operation_journal_path,
        &mut operation_journal,
        "finalize-validity",
        "finalizeStep()",
        &rollup,
        &[("ROLLUP", &rollup), ("SUB_ID", &final_sub)],
        Some(attestation_confirmation.block_number),
    );
    let already_finalized = cast_call(&rpc, &rollup, "isFinalized(uint256)(bool)", &[&final_sub])
        .trim()
        .eq_ignore_ascii_case("true");
    let finalize_confirmation = if finalize_intent.confirmation.is_some() {
        execute_full_withdrawal_call(
            &rpc,
            chain_id,
            &l1_signer,
            &operation_journal_path,
            &mut operation_journal,
            "finalize-validity",
            &finalize_intent.target,
            &finalize_intent.calldata,
            finalize_intent.value,
        )
    } else if finalize_intent.external_completion.is_some() || already_finalized {
        reconcile_external_full_withdrawal_effect(
            &rpc,
            chain_id,
            &operation_journal_path,
            &mut operation_journal,
            "finalize-validity",
            &rollup,
            &FullWithdrawalEventExpectation::Finalized {
                submission_id: final_submission_id,
                state_root: final_state_root.to_string(),
            },
        )
        .unwrap_or_else(|| {
            die(
                "submission is finalized but its exact Finalized event is not yet covered by the durable L1 head; retry after finality",
            )
        })
    } else {
        execute_full_withdrawal_call(
            &rpc,
            chain_id,
            &l1_signer,
            &operation_journal_path,
            &mut operation_journal,
            "finalize-validity",
            &finalize_intent.target,
            &finalize_intent.calldata,
            finalize_intent.value,
        )
    };
    if !read_bool_view_at(
        &rpc,
        &rollup,
        "isFinalized(uint256)",
        &final_sub,
        finalize_confirmation.block_number,
    ) || !read_bool_view_at(
        &rpc,
        &rollup,
        "isFinalizedStateRoot(bytes32)",
        final_state_root,
        finalize_confirmation.block_number,
    ) {
        die("finalized submission/root canonical receipt-block read-back failed");
    }

    // The aggregate finalization released every post of this submitter (`finalize` raises the
    // bond's released count to the finalized post), so none of its bond is locked: take it back.
    // A journaled withdrawal replays its exact intent after a crash.
    if let Some(intent) = operation_journal.calls.get("withdraw-bond").cloned() {
        execute_full_withdrawal_call(
            &rpc,
            chain_id,
            &l1_signer,
            &operation_journal_path,
            &mut operation_journal,
            "withdraw-bond",
            &intent.target,
            &intent.calldata,
            intent.value,
        );
    } else {
        let bond = cast_call(
            &rpc,
            &rollup,
            "bonds(address)(uint96,uint48,uint48)",
            &[&depositor_hex],
        );
        let fields: Vec<&str> = bond.lines().map(str::trim).collect();
        let [balance, posted, released] = fields[..] else {
            die(format!(
                "the rollup's bond for {depositor_hex} is unreadable: {bond:?}"
            ))
        };
        if posted != released {
            die(format!(
                "the bond still counts {posted} posts with {released} released after the finalization"
            ));
        }
        if parse_u64_quantity(balance, "bond balance") != 0 {
            let calldata = cast(&["calldata", "withdrawBond(uint256)", balance]);
            execute_full_withdrawal_call(
                &rpc,
                chain_id,
                &l1_signer,
                &operation_journal_path,
                &mut operation_journal,
                "withdraw-bond",
                &rollup,
                calldata.trim(),
                0,
            );
        }
    }

    // 7. withdrawNative.  Dry-run only materializes the exact large calldata; the durable
    // write-ahead intent owns the actual broadcast and restart reconciliation.
    eprintln!("[withdraw] withdrawNative (real withdrawal MLE) → manager {manager}…");
    let native_descriptor =
        full_withdrawal_descriptor(&persisted_artifacts.payout_json, "withdrawal_payout.json");
    let native_nullifier = native_descriptor.nullifier.clone();
    let native_intent = prepare_run_close_full_withdrawal_step(
        &contracts_dir,
        &rpc,
        chain_id,
        &l1_signer,
        &operation_journal_path,
        &mut operation_journal,
        "withdraw-native",
        "withdrawNativeStep()",
        &rollup,
        &[("ROLLUP", &rollup), ("MANAGER", &manager)],
        Some(finalize_confirmation.block_number),
    );
    let native_used = cast_call(
        &rpc,
        &rollup,
        "withdrawalNullifierUsed(bytes32)(bool)",
        &[&native_nullifier],
    )
    .trim()
    .eq_ignore_ascii_case("true");
    let native_withdrawal_confirmation = if native_intent.confirmation.is_some() {
        execute_full_withdrawal_call(
            &rpc,
            chain_id,
            &l1_signer,
            &operation_journal_path,
            &mut operation_journal,
            "withdraw-native",
            &native_intent.target,
            &native_intent.calldata,
            native_intent.value,
        )
    } else if native_intent.external_completion.is_some() || native_used {
        reconcile_external_full_withdrawal_effect(
            &rpc,
            chain_id,
            &operation_journal_path,
            &mut operation_journal,
            "withdraw-native",
            &rollup,
            &FullWithdrawalEventExpectation::NativeWithdrawn {
                recipient: native_descriptor.recipient.clone(),
                amount: native_descriptor.amount,
                nullifier: native_descriptor.nullifier.clone(),
                intmax_block_number: native_descriptor.intmax_block_number,
            },
        )
        .unwrap_or_else(|| {
            die(
                "native withdrawal nullifier is used but its exact event is not yet covered by the durable L1 head",
            )
        })
    } else {
        execute_full_withdrawal_call(
            &rpc,
            chain_id,
            &l1_signer,
            &operation_journal_path,
            &mut operation_journal,
            "withdraw-native",
            &native_intent.target,
            &native_intent.calldata,
            native_intent.value,
        )
    };
    if !read_bool_view_at(
        &rpc,
        &rollup,
        "withdrawalNullifierUsed(bytes32)",
        &native_nullifier,
        native_withdrawal_confirmation
            .finalized_checkpoint
            .block_number,
    ) {
        die("canonical withdrawNative receipt did not consume the manifested nullifier");
    }

    // 7b. Multitoken Phase 5b: the ERC-20 lane — withdrawERC20 (its own chain + the SAME
    //     withdrawal VK) credits pendingTokenWithdrawals[t][manager].
    let erc20_withdrawal_confirmation = if let Some((token_index, ..)) = &erc20_env {
        eprintln!(
            "[withdraw] withdrawERC20 (real withdrawal MLE, token {token_index}) → manager {manager}…"
        );
        let erc20_descriptor = full_withdrawal_descriptor(
            persisted_artifacts
                .erc20_payout_json
                .as_deref()
                .unwrap_or_else(|| die("ERC-20 lane has no persisted payout artifact")),
            "erc20_withdrawal_payout.json",
        );
        let erc20_nullifier = erc20_descriptor.nullifier.clone();
        let erc20_intent = prepare_run_close_full_withdrawal_step(
            &contracts_dir,
            &rpc,
            chain_id,
            &l1_signer,
            &operation_journal_path,
            &mut operation_journal,
            "withdraw-erc20",
            "withdrawErc20Step()",
            &rollup,
            &[("ROLLUP", &rollup), ("MANAGER", &manager)],
            Some(finalize_confirmation.block_number),
        );
        let erc20_used = cast_call(
            &rpc,
            &rollup,
            "withdrawalNullifierUsed(bytes32)(bool)",
            &[&erc20_nullifier],
        )
        .trim()
        .eq_ignore_ascii_case("true");
        let confirmation = if erc20_intent.confirmation.is_some() {
            execute_full_withdrawal_call(
                &rpc,
                chain_id,
                &l1_signer,
                &operation_journal_path,
                &mut operation_journal,
                "withdraw-erc20",
                &erc20_intent.target,
                &erc20_intent.calldata,
                erc20_intent.value,
            )
        } else if erc20_intent.external_completion.is_some() || erc20_used {
            reconcile_external_full_withdrawal_effect(
                &rpc,
                chain_id,
                &operation_journal_path,
                &mut operation_journal,
                "withdraw-erc20",
                &rollup,
                &FullWithdrawalEventExpectation::Erc20Withdrawn {
                    recipient: erc20_descriptor.recipient.clone(),
                    token_index: erc20_descriptor.token_index,
                    amount: erc20_descriptor.amount,
                    nullifier: erc20_descriptor.nullifier.clone(),
                    intmax_block_number: erc20_descriptor.intmax_block_number,
                },
            )
            .unwrap_or_else(|| {
                die(
                    "ERC-20 withdrawal nullifier is used but its exact event is not yet covered by the durable L1 head",
                )
            })
        } else {
            execute_full_withdrawal_call(
                &rpc,
                chain_id,
                &l1_signer,
                &operation_journal_path,
                &mut operation_journal,
                "withdraw-erc20",
                &erc20_intent.target,
                &erc20_intent.calldata,
                erc20_intent.value,
            )
        };
        if !read_bool_view_at(
            &rpc,
            &rollup,
            "withdrawalNullifierUsed(bytes32)",
            &erc20_nullifier,
            confirmation.finalized_checkpoint.block_number,
        ) {
            die("canonical withdrawERC20 receipt did not consume the manifested nullifier");
        }
        Some(confirmation)
    } else {
        None
    };

    // 8. pullChannelFunds (manager pulls its escrowed credit out of the rollup).
    eprintln!("[withdraw] pullChannelFunds() on manager {manager}…");
    let pull_native_calldata = cast(&["calldata", "pullChannelFunds()"]);
    let pull_native_intent = ensure_full_withdrawal_call_intent(
        &rpc,
        chain_id,
        &l1_signer,
        &operation_journal_path,
        &mut operation_journal,
        "manager-pull-native",
        &manager,
        pull_native_calldata.trim(),
        0,
        Some(native_withdrawal_confirmation.block_number),
    );
    let pending_native = cast_call(
        &rpc,
        &rollup,
        "pendingWithdrawals(address)(uint256)",
        &[&manager],
    );
    let pending_native = parse_u64_quantity(
        pending_native.split_whitespace().next().unwrap_or_default(),
        "manager native pending credit",
    );
    let pull_native_confirmation = if pull_native_intent.confirmation.is_some() {
        execute_full_withdrawal_call(
            &rpc,
            chain_id,
            &l1_signer,
            &operation_journal_path,
            &mut operation_journal,
            "manager-pull-native",
            &pull_native_intent.target,
            &pull_native_intent.calldata,
            pull_native_intent.value,
        )
    } else if pull_native_intent.external_completion.is_some() || pending_native == 0 {
        reconcile_external_full_withdrawal_effect(
            &rpc,
            chain_id,
            &operation_journal_path,
            &mut operation_journal,
            "manager-pull-native",
            &manager,
            &FullWithdrawalEventExpectation::ChannelFundsPulled {
                token_index: 0,
                minimum_amount: native_descriptor.amount,
            },
        )
        .unwrap_or_else(|| {
            die(
                "manager native credit is zero but the exact permissionless pull event is not yet durable",
            )
        })
    } else {
        execute_full_withdrawal_call(
            &rpc,
            chain_id,
            &l1_signer,
            &operation_journal_path,
            &mut operation_journal,
            "manager-pull-native",
            &pull_native_intent.target,
            &pull_native_intent.calldata,
            pull_native_intent.value,
        )
    };
    if read_u64_view_at(
        &rpc,
        &rollup,
        "pendingWithdrawals(address)",
        &[&manager],
        pull_native_confirmation.finalized_checkpoint.block_number,
    ) != 0
    {
        die("manager native pending credit remained after canonical pullChannelFunds receipt");
    }
    // 8b. pullChannelTokenFunds(t) — the ERC-20 mirror (measured balanceOf delta).
    if let Some((token_index, ..)) = &erc20_env {
        eprintln!("[withdraw] pullChannelTokenFunds({token_index}) on manager {manager}…");
        let token_index_text = token_index.to_string();
        let calldata = cast(&[
            "calldata",
            "pullChannelTokenFunds(uint32)",
            &token_index_text,
        ]);
        let intent = ensure_full_withdrawal_call_intent(
            &rpc,
            chain_id,
            &l1_signer,
            &operation_journal_path,
            &mut operation_journal,
            "manager-pull-erc20",
            &manager,
            calldata.trim(),
            0,
            Some(
                erc20_withdrawal_confirmation
                    .as_ref()
                    .unwrap_or_else(|| die("ERC-20 pull has no causal withdrawal confirmation"))
                    .block_number,
            ),
        );
        let pending_token = cast_call(
            &rpc,
            &rollup,
            "pendingTokenWithdrawals(uint32,address)(uint256)",
            &[&token_index_text, &manager],
        );
        let pending_token = parse_u64_quantity(
            pending_token.split_whitespace().next().unwrap_or_default(),
            "manager ERC-20 pending credit",
        );
        let confirmation = if intent.confirmation.is_some() {
            execute_full_withdrawal_call(
                &rpc,
                chain_id,
                &l1_signer,
                &operation_journal_path,
                &mut operation_journal,
                "manager-pull-erc20",
                &intent.target,
                &intent.calldata,
                intent.value,
            )
        } else if intent.external_completion.is_some() || pending_token == 0 {
            reconcile_external_full_withdrawal_effect(
                &rpc,
                chain_id,
                &operation_journal_path,
                &mut operation_journal,
                "manager-pull-erc20",
                &manager,
                &FullWithdrawalEventExpectation::ChannelFundsPulled {
                    token_index: *token_index,
                    minimum_amount: erc20_env
                        .as_ref()
                        .map(|(_, amount, _)| *amount)
                        .unwrap_or(0),
                },
            )
            .unwrap_or_else(|| {
                die(
                    "manager ERC-20 credit is zero but the exact permissionless pull event is not yet durable",
                )
            })
        } else {
            execute_full_withdrawal_call(
                &rpc,
                chain_id,
                &l1_signer,
                &operation_journal_path,
                &mut operation_journal,
                "manager-pull-erc20",
                &intent.target,
                &intent.calldata,
                intent.value,
            )
        };
        if read_u64_view_at(
            &rpc,
            &rollup,
            "pendingTokenWithdrawals(uint32,address)",
            &[&token_index_text, &manager],
            confirmation.finalized_checkpoint.block_number,
        ) != 0
        {
            die("manager ERC-20 pending credit remained after canonical token pull receipt");
        }
    }
    operation_journal.complete = true;
    write_private_json_at(&operation_journal_path, &operation_journal);
    println!(
        "[withdraw] OK: {withdrawal_amount} native withdrawn from the rollup into manager {manager} \
         (now `claim` per member to distribute)."
    );
}

/// A-3 P5-B: emit the channel's member registration record (the 3 CLI co-signing members), derived
/// deterministically — NO proving. Writes `cli_reg_record.json` and prints it. A deploy script
/// reads it to `registerChannel` the channel with these members AND bind the manager to them, so
/// the member-set commitment the close proof binds and the registration block `withdraw` posts both
/// match this single on-chain registration. The recipients use the canonical per-(channel, slot)
/// formula (`ChannelMemberKeys::to_reg_record`) so they equal the recipients
/// `build_channel_withdrawal` emits.
fn cmd_export_reg_record() {
    let s = serde_json::to_string_pretty(&build_reg_record()).unwrap_or_else(|e| die(e));
    fs::write("cli_reg_record.json", &s)
        .unwrap_or_else(|e| die(format!("write cli_reg_record.json: {e}")));
    println!("{s}");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    // Release MSU gate must run before *every* mutation-capable prelude too. In particular, the
    // normal process startup rolls a PREPARED inter-channel 2PC journal forward before dispatch;
    // leaving the rejection only in the match arm meant invoking the disabled command could still
    // replace two channel states and retire a recovery journal before printing "disabled". Those
    // writes were not an MSU, but they violated the stronger operational invariant promised by
    // this entry point: a disabled MSU request has no side effects at all.
    if cmd == "member-update" {
        cmd_member_update(&args);
    }
    let detached_precompute_bypass = cmd == "precompute-falcon-aggregate"
        && std::env::var(DETACHED_PRECOMPUTE_LOCK_BYPASS_ENV).as_deref() == Ok("1");
    // `publish-wallet-validity` and `pw-finalize` are L1 drivers, not channel transitions: they
    // read only immutable setup files (`channel_backing.json`) and their own staged inputs, write
    // only their own receipt and journal files (each journal under its own lock), and never read
    // or write `cli_state.json`. They wait minutes on L1 finality while the channel keeps
    // advancing, so they take neither the channel state lock nor run its state recovery.
    // `l1-call` signs and sends one L1 call and touches no channel file at all.
    let l1_driver = matches!(cmd, "publish-wallet-validity" | "pw-finalize" | "l1-call");
    // Read-only projections of a published snapshot file: never queue behind a writer, never
    // run recoveries.
    let read_only_view = matches!(cmd, "slot-view" | "member-info");
    // `prove-claim-delegation` is a pure prover: delegation on stdin, artifact on stdout; it
    // touches no channel state, key file or L1.
    if cmd == "prove-claim-delegation" {
        cmd_prove_claim_delegation();
        return;
    }
    // SECURITY: this lock is deliberately process-wide and acquired before recovery.  Per-file
    // atomic writes prevent torn JSON, but only serialization prevents an older init/cosign image
    // from overwriting a settlement PREPARED by another process.  The bypasses are the
    // digest-keyed detached proof-cache worker described at its spawn site above and the two L1
    // drivers, none of which touches the channel state.
    let state_lock_bypass = detached_precompute_bypass || l1_driver || read_only_view;
    let _state_process_lock = (!state_lock_bypass).then(CliStateProcessLock::acquire);
    // A prepared two-channel transfer is a mutation barrier for either involved channel command,
    // not merely for the next inter-transfer. If the previous process died after replacing A but
    // before replacing B, allowing (for example) a burn or token registration to extend either
    // half-head would make deterministic roll-forward impossible and leave value one-sided.
    // Recovery is idempotent and a no-op when the sibling journal directory does not exist.
    if !state_lock_bypass {
        deposit_recovery::recover();
        burn_recovery::recover();
        recover_pending_inter_transfers();
    }
    match cmd {
        "setup-backing" => cmd_setup_backing(&args),
        "init" => cmd_init(&args),
        "gen-contribution" => cmd_gen_contribution(&args), // dev/test: simulate a browser delegate
        "gen-send" => cmd_gen_send(&args),                 /* dev/test: simulate a browser */
        // delegate SENDING
        "add-genesis-sig" => cmd_add_genesis_sig(&args),
        "send" => cmd_send(&args),
        "l1-call" => cmd_l1_call(&args),
        "install-exit-kit" => cmd_install_exit_kit(&args),
        "export-close-deployment-manifest" => cmd_export_close_deployment_manifest(&args),
        "cosign" => cmd_cosign(&args),
        "slot-view" => cmd_slot_view(&args),
        "inflate-debit" => cmd_inflate_debit(&args),
        "member-info" => cmd_member_info(&args),
        "cosign-partial" => cmd_cosign_partial(&args),
        "cosign-merge" => cmd_cosign_merge(&args),
        "cosign-batch" => cmd_cosign_batch(&args),
        "cosign-refresh" => cmd_cosign_refresh(&args),
        "cosign-inter-transfer" => cmd_cosign_inter_transfer(&args),
        "cosign-inter-credit" => inter_credit::cmd_cosign_inter_credit(&args),
        "recover-inter-transfers" => {
            recover_pending_inter_transfers();
            println!("inter-transfer recovery complete");
        }
        "publish-snapshot" => cmd_publish_snapshot(&args),
        "cosign-burn-send" => cmd_cosign_burn_send(&args),
        "finalize" => cmd_finalize(&args),
        "precompute-falcon-aggregate" => cmd_precompute_falcon_aggregate(),
        "balance" => cmd_balance(),
        "register-token" => cmd_register_token(&args),
        "refresh" => cmd_refresh(&args),
        // A-3 P3: `close` builds the real close proof from wallet state and submits it on-chain.
        "close" => cmd_close(&args),
        // A-3 P4: `settle` finalizes the close after the challenge period (no proof calldata).
        "settle" => cmd_settle(&args),
        // A-3 P4: `claim` proves + submits a member's withdrawal claim and pulls the credit.
        "claim" => cmd_claim(&args),
        // A-3 P4: `withdraw` builds the channel-withdrawal proof set and drives the full on-chain
        // pipeline (register → deposit → postBlock×3 → finalize → withdrawNative →
        // pullChannelFunds).
        "withdraw" => cmd_withdraw(&args),
        // A-3 P5-B: print/write the channel's member registration record (no proving) so a deploy
        // script can `registerChannel` + bind the manager to the SAME members the close/withdraw
        // proofs use (lets one on-chain registration serve the whole close lifecycle).
        "export-reg-record" => cmd_export_reg_record(),
        "deploy-settlement" => cmd_deploy_settlement(&args),
        "verify-settlement-binding" => cmd_verify_settlement_binding(&args),
        "inspect-l1-deposit" => cmd_inspect_l1_deposit(&args),
        "preflight-l1-deposit" => deposit_capacity::preflight(&args),
        "reserve-l1-deposit" => deposit_capacity::reserve(&args),
        "bind-l1-deposit-reservation" => deposit_capacity::bind(&args),
        "cosign-l1-deposit-import" => cmd_cosign_l1_deposit_import(&args),
        "export-wallet-validity-config" => {
            let output = args.get(1).unwrap_or_else(|| die("output path required"));
            let arities: Vec<u32> = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("2,4,8,16")
                .split(',')
                .map(|s| s.parse().unwrap_or_else(|_| die("invalid validity arity")))
                .collect();
            let config =
                intmax3_zkp::validity_prover_service::export_wallet_validity_config(&arities)
                    .unwrap_or_else(|e| die(e));
            write_private_bytes_at(Path::new(output), config.as_bytes());
        }
        "publish-wallet-validity" => cmd_publish_wallet_validity(&args),
        "pw-finalize" => cmd_pw_finalize(&args),
        "cancel-close" => cmd_cancel_close(&args),
        "post-close-claim" => cmd_post_close_claim(&args),
        "late-incoming-binding" => cmd_late_incoming_binding(&args),
        // SECURITY: the DELIBERATE, acknowledged path for a `cli_state.json` that pre-dates a
        // replay ledger. It replaces the old `#[serde(default)]`, which did the same reset in
        // silence on every load.
        "member-update" => cmd_member_update(&args),
        "migrate-state" => cmd_migrate_state(&args),
        _ => {
            eprintln!(
                "usage: channel_member <setup-backing|init|gen-contribution|gen-send|send|install-exit-kit|cosign|cosign-batch|cosign-burn-send|recover-inter-transfers|publish-snapshot|register-token|refresh|deploy-settlement|verify-settlement-binding|inspect-l1-deposit|cosign-l1-deposit-import|pw-finalize|close|settle|withdraw|claim|cancel-close|post-close-claim|late-incoming-binding|precompute-falcon-aggregate|migrate-state|...> ...\n  late-incoming-binding <descriptor.json> <close_intent_digest> <finalized_balance_state_h1> <out.json> [signed_head_digest]: prove the recipient binding of a post-close incoming payment under the closed head, or, when the payee has no slot there, under the archived N-of-N signed head it joined on together with that head's proof\n  install-exit-kit <public_backing_envelope.json>: cryptographically verify and fsync a content-addressed signer-independent kit receipt for the exact current head\n  export-close-deployment-manifest <out.json> <rpc_url>: write the public_close_publisher deployment manifest (schema 4) from the ACTIVE settlement binding, re-reading every runtime code hash and all five pinned compact-v2 adapter/core pairs at the activation checkpoint; prints the manifest SHA-256 pin\n  verify-settlement-binding <manager> <rpc> <rollup> <verifier>: keyless read-back of the durable ACTIVE binding after participant and finalized-L1 revalidation\n  precompute-falcon-aggregate: prove + persist the current finalized state's reusable Falcon aggregate artifact\n  cosign-partial <payload.json> <out.json>: CLUSTER: run the co-sign gate and sign with THIS host slot(s) only (INTMAX_CLUSTER_SIGN_SLOTS); head not advanced\n  cosign-merge <payload.json> <signatures.json> <out_state.json>: CLUSTER: verify pooled signatures and adopt the N-of-N head, or print complete:false + missing slots (JSON) with exit 3\n  cosign-inter-transfer <debit_payload.json> <descriptor.json> <out.json>: SOURCE side of an inter-channel transfer: sign and commit the debit, validate the destination credit in memory, write the pending-credit package for the destination (no destination signature)\n  cosign-inter-credit <pending_credit.json> [--source-block=<n>]: DESTINATION side: re-verify the package from scratch, require the source block POSTED on L1 (postedHeadDigest), then sign and commit both import states; exit 3 = not posted yet (nothing written), idempotent\n  recover-inter-transfers: idempotently roll forward any fsynced PREPARED inter-transfer journal (single-leg, or a two-channel one left by an older build) before accepting another mutation\n  publish-snapshot [out.json]: atomically re-publish the authoritative private snapshot without signing or advancing state\n  migrate-state [--i-understand-this-resets-replay-ledgers] [--i-understand-this-resets-anti-equivocation-ledger]: one-time, EXPLICIT repair of a cli_state.json written before a required security ledger existed\n  multi-token (§N): send/gen-send take [token_slot]; claim takes [token_slot]; inspect-l1-deposit emits the canonical producer request; cosign-l1-deposit-import <slot|auto> <tx_hash> <rpc_url> reads amount/depositor/token_index FROM THE CHAIN; register-token <base_token_index> appends a cosigned registry entry; refresh <slot> [token_slot] re-encrypts a CLI member's own position so it can send again after a homomorphic credit"
            );
            exit(2);
        }
    }
}

/// `init` = CREATE-OR-JOIN. The first call CREATES the channel (3 members + this delegate at slot
/// 3, genesis v0). Each later call JOINS the existing channel as a NEW delegate at the next free
/// slot — a state-PRESERVING membership add: the CURRENT balances and any sends already made are
/// kept, the new delegate's slot is added, `state_version` is bumped, and the 3 members re-sign. So
/// joining AFTER sends does NOT wipe them, and multiple browsers are DISTINCT delegates (slots
/// 3,4,5,…) in the SAME channel.
fn cmd_init(args: &[String]) {
    let contrib_path = args
        .get(1)
        .unwrap_or_else(|| die("init needs <browser_contribution.json>"));
    let out_path = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("channel_snapshot.json");
    let contrib: BrowserContribution = read_json(contrib_path);
    let new_delegate = MemberInfo {
        slot: 0, // assigned by create/join
        pk_g: Bytes32::from_hex(&contrib.pk_g)
            .unwrap_or_else(|e| die(format!("parse browser pk_g: {e:?}"))),
        pk_b: Bytes32::from_hex(&contrib.pk_b)
            .unwrap_or_else(|e| die(format!("parse browser pk_b: {e:?}"))),
        regev_pk: contrib.regev_pk.clone(),
    };
    // SECURITY (A-1): `contrib.genesis_ct` is READ OFF THE WIRE AND DISCARDED — deliberately. It
    // is a self-declared opening balance with no backing, and neither the create nor the join path
    // installs it any more (see `create_channel` / `join_delegate`). The field is still REQUIRED by
    // the wire format so existing browsers/relays keep working unchanged; it simply has no effect.
    // B-1b fail-closed: the delegate's L1 exit address must be present and nonzero BEFORE any
    // channel state is assembled or signed.
    let new_recipient = parse_contribution_recipient(&contrib.recipient);
    let previous = Path::new(STATE_FILE).exists().then(load_state);

    // IDEMPOTENT RE-JOIN (pk_g dedup): if a member with this EXACT pk_g already exists, the join is
    // a no-op — return that member's existing slot and the CURRENT snapshot UNCHANGED.
    // Re-running `init` with the same browser contribution (e.g. a retried request, or a
    // browser that lost its local copy) must NOT allocate a new slot, bump state_version, or
    // grow delegate_count: doing so caused slot collisions on re-join. Only a genuinely NEW
    // pk_g advances to the next free slot.
    if let Some(prev) = previous.as_ref() {
        if let Some(existing) = prev
            .snapshot
            .members
            .iter()
            .find(|m| m.pk_g == new_delegate.pk_g)
        {
            let slot = existing.slot;
            let dc = prev.snapshot.record.delegate_count;
            let v = prev.snapshot.state.balance_state.state_version;
            // Re-publish the UNCHANGED snapshot so the caller's out_path is current; cli_state is
            // left exactly as-is (no state bump, no ledger change).
            write_json(out_path, &prev.snapshot);
            let mc = prev.snapshot.record.member_count;
            println!(
                "delegate at slot {slot} (idempotent re-join: pk_g already present; member_count={mc}, delegate_count={dc}, state_version={v}). Browser: wallet_import_channel(<{out_path}>)."
            );
            return;
        }
        // Delegates join after settlement deployment (appended at the delegate boundary; the
        // deployed participant snapshot stays a prefix of every later state — see
        // `require_active_settlement_binding`). The only window that refuses a NEW pk_g is a
        // deployment in flight: a PREPARED binding pins the exact snapshot being deployed, and a
        // join then would make the resumed deployment register a different participant set.
        // This concerns delegates only; the sig-cluster (cosigners) never changes after deployment.
        if let Some(binding) = &prev.settlement_binding {
            if binding.status == SettlementBindingStatus::Prepared {
                die(format!(
                    "delegate join is paused while settlement {:?} is being deployed (PREPARED for \
                     participant root {} / {} slots at state {}). Retry after deploy-settlement \
                     completes; re-running init with an EXISTING pk_g remains idempotent.",
                    binding.manager,
                    binding.participant_root,
                    binding.participant_count,
                    binding.snapshot_state_digest,
                ));
            }
        }
    }

    // SECURITY: every replay ledger must SURVIVE a delegate join — dropping one here would let a
    // join re-open an already-consumed transfer or L1 deposit for a second credit.
    let (prior_applied, prior_spent, prior_imported, prior_signing_ledger) = previous
        .as_ref()
        .map(|prev| {
            (
                prev.applied_tx_identities.clone(),
                prev.spent_tx_identities.clone(),
                prev.imported_deposits.clone(),
                prev.state_signing_ledger.clone(),
            )
        })
        .unwrap_or_else(|| {
            (
                HashSet::new(),
                HashSet::new(),
                HashSet::new(),
                BTreeMap::new(),
            )
        });
    let (record, unsigned_state, members, controlled, slot) = if let Some(prev) = previous.as_ref()
    {
        // SECURITY (A-1, doc/tasks/b2-delegate-close-threat-model.md §9): `new_ct` is DELIBERATELY
        // NOT passed to `join_delegate`. A joiner's self-declared opening ciphertext is unbacked
        // value; see the argument at `join_delegate`. The join opens the slot at the canonical
        // zero.
        join_delegate(prev, new_delegate, new_recipient)
    } else {
        // SECURITY (A-1, genesis half): likewise NOT passed to `create_channel`. This is the path
        // the product actually takes (the first browser CREATES channel N, later browsers JOIN),
        // so closing only the join lane would have left the shipped flow wide open.
        create_channel(new_delegate, new_recipient)
    };

    // hunt-2 T1-7 (d): before anything is signed, check this host has not put the same co-signer
    // keys into a channel of another deployment. Fatal at creation; a warning for a join into a
    // channel that already exists (see `guard_cosigner_keys_against_reuse`).
    {
        let cosigner_pk_gs: Vec<String> = members
            .iter()
            .filter(|member| (member.slot as usize) < record.member_count as usize)
            .map(|member| member.pk_g.to_hex())
            .collect();
        guard_cosigner_keys_against_reuse(&cosigner_pk_gs, previous.is_none());
    }

    let settled_tx_accumulator = previous
        .as_ref()
        .map(|prev| prev.snapshot.settled_tx_accumulator.clone())
        .unwrap_or_else(default_settled_tx_accumulator);
    let snapshot = ChannelSnapshot {
        record,
        state: unsigned_state,
        members,
        // Genesis starts empty; a later delegate join must retain the exact authenticated
        // accumulator instead of silently resetting already-settled history.
        settled_tx_accumulator,
    };
    let mut cli = CliState {
        state_schema_version: STATE_SCHEMA_VERSION,
        controlled,
        snapshot,
        accepted_send_receipts: previous
            .as_ref()
            .map(|s| s.accepted_send_receipts.clone())
            .unwrap_or_default(),
        credit_safety_bounds: previous
            .as_ref()
            .map(|p| p.credit_safety_bounds.clone())
            .unwrap_or_default(),
        deposit_capacity_reservations: previous
            .as_ref()
            .map(|p| p.deposit_capacity_reservations.clone())
            .unwrap_or_default(),
        applied_tx_identities: prior_applied,
        spent_tx_identities: prior_spent,
        imported_deposits: prior_imported,
        state_signing_ledger: prior_signing_ledger,
        // A join after deployment must keep the ACTIVE binding: it names the deployed manager, and
        // dropping it would lose the channel's exit path and re-allow a second deployment.
        settlement_binding: previous.as_ref().and_then(|s| s.settlement_binding.clone()),
        // A delegate join changes the authenticated channel record. Even though its balance row
        // opens at zero, do not carry an archive verified against the older record: the new head
        // must be exported, verified and installed before any subsequent signature is released.
        signer_exit_kit_receipt: None,
        prepared_exit_kit_receipt: None,
        prepared_exit_kit_receipt_verified: false,
        admitted_credit_sources: HashSet::new(),
        signer_exit_kit_receipt_verified: false,
    };

    let opening = cli.snapshot.state.clone();
    if let Some(prev) = &previous {
        // The join constructor authenticates a new zero opening without changing old balances.
        // Preserve prior bounds rather than losing precision on enrollment.
        admit_credit_safe_successor(&mut cli, &prev.snapshot.state, &opening)
            .unwrap_or_else(|error| die(error));
    } else {
        let bounds = credit_bounds_for(&cli, &opening).unwrap_or_else(|error| die(error));
        cli.credit_safety_bounds
            .insert(opening.digest.to_hex(), bounds);
    }

    // No signature leaves the process before the decision and exact bytes are fsynced in `cli`.
    // Genesis retains the stronger deposit-backing gate; delegate joins use the ordinary
    // validated, value-preserving successor gate described at `join_delegate`.
    let record = cli.snapshot.record.clone();
    let controlled = cli.controlled.clone();
    require_daemon_signer(&record, &controlled).unwrap_or_else(|e| die(e));
    let mut signed_state = cli.snapshot.state.clone();
    if previous.is_none() {
        let (balance_vd, attestation, _) = load_backing();
        for member in &controlled {
            let signature = ledgered_state_signature_with(
                &mut cli,
                &record,
                member,
                &signed_state,
                StateSigningPurpose::Genesis,
                None,
                None,
                |keys| {
                    sign_state_if_backed(
                        keys,
                        member.slot as u8,
                        &record,
                        &signed_state,
                        &attestation,
                        &balance_vd,
                    )
                    .map_err(|e| format!("REFUSING TO SIGN genesis — {e}"))
                },
            )
            .unwrap_or_else(|error| die(error));
            add_signature(&mut signed_state, signature);
        }
    } else {
        for member in &controlled {
            let signature = ledgered_state_signature(
                &mut cli,
                &record,
                member,
                &signed_state,
                StateSigningPurpose::DelegateJoin,
                None,
            )
            .unwrap_or_else(|error| die(error));
            add_signature(&mut signed_state, signature);
        }
    }
    verify_all_signatures(&record, &cli.snapshot.members, &signed_state)
        .unwrap_or_else(|e| die(format!("state not fully/validly member-signed: {e}")));
    cli.snapshot.state = signed_state;
    let dc = cli.snapshot.record.delegate_count;
    let mc = cli.snapshot.record.member_count;
    let v = cli.snapshot.state.balance_state.state_version;
    save_state(&cli);
    write_json(out_path, &cli.snapshot);
    println!(
        "delegate at slot {slot} (member_count={mc}, delegate_count={dc}, state_version={v}). Browser: wallet_import_channel(<{out_path}>)."
    );
}

#[cfg(test)]
#[path = "channel_member/join_regev_key_gate_tests.rs"]
mod join_regev_key_gate_tests;

/// DEV/TEST ONLY: simulate the browser's `wallet_genesis_contribution` — generate a delegate's keys
/// + encrypt its opening balance, and emit a `BrowserContribution` JSON. Lets the relay flow be
/// driven headlessly. `gen-contribution <balance> <seed> <out.json>`.
fn cmd_gen_contribution(args: &[String]) {
    let balance: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(50);
    let seed: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
    let out = args
        .get(3)
        .map(String::as_str)
        .unwrap_or("contribution.json");
    // SECURITY: routed through `keys_for`, NOT a second inline `MemberKeys::generate`. If this kept
    // the old `seed_from_u64` derivation while `cli_active_keys` used the KDF, the delegate
    // identity would silently diverge between `gen-contribution` and `init` — the Phase-3 finding-7
    // failure that leaves a channel unclosable. `seed` is a public slot LABEL here, not key
    // material (doc/tasks/cosigner-key-provenance.md §4.3).
    let keys = keys_for(seed);
    let (ct, _w) = encrypt_amount(
        &mut StdRng::seed_from_u64(seed ^ 0xA11CE),
        &keys.regev_pk,
        balance,
    )
    .unwrap_or_else(|e| die(e));
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Contribution {
        regev_pk: RegevPk,
        pk_g: String,
        pk_b: String,
        genesis_ct: RegevCiphertext,
        /// B-1b: the simulated delegate's L1 exit address (nonzero, seed-derived).
        recipient: String,
    }
    // B-1b: deterministic NONZERO per-seed exit address (a real browser passes the user's
    // MetaMask address here).
    let recipient = Address::from_u32_slice(&[0xDE1E_0000u32.wrapping_add(seed as u32); 5])
        .unwrap_or_else(|e| die(format!("derive contribution recipient: {e:?}")));
    write_json(
        out,
        &Contribution {
            regev_pk: keys.regev_pk.clone(),
            pk_g: keys.pk_g().to_hex(),
            pk_b: keys.pk_b().to_hex(),
            genesis_ct: ct,
            recipient: recipient.to_hex(),
        },
    );
    println!("wrote {out} (delegate balance {balance}, seed {seed})");
}

/// dev/test: simulate a browser delegate SENDING — the send-side counterpart of
/// `gen-contribution`. Rebuilds the delegate identity AND its genesis balance witness
/// deterministically from `(balance, seed)` (the exact randomness `gen-contribution` used), finds
/// the delegate's slot in the given snapshot by `pk_g`, and builds a complete `SendPayload`
/// (E-1 proof included) WITHOUT touching `cli_state.json` — stateless, so payload generation can
/// run in parallel and against any snapshot copy.
///
/// SOUNDNESS OF THE SIMULATION: valid only while the delegate's slot ciphertext at the selected
/// token position is one this stateless simulator can OPEN — either the canonical zero opening
/// every delegate slot now starts at (A-1; balance must then be 0), or the deterministic
/// `encrypt_amount(seed, pk, balance)` ct for legacy seeded snapshots. Both are checked
/// fail-closed against the snapshot below, so a stale witness can never produce a payload that
/// would waste a co-sign round.
///
/// NOTE (A-1): a delegate no longer opens with a self-declared balance, so the `<balance>`
/// argument is 0 for every delegate created by the current CLI/browser flow. A FUNDED delegate
/// (post L1-deposit-import or post-transfer) cannot be driven from here at all — its ciphertext is
/// not reproducible from `(balance, seed)` — and the guard says so rather than guessing.
///
/// usage: gen-send <balance> <seed> <to_slot> <amount> [snapshot.json] [out.json] [token_slot]
/// `token_slot` (OPTIONAL, default 0) selects the LOCAL token position (multitoken §N-3). Every
/// unfunded position is the canonical zero ct, so a nonzero `token_slot` behaves exactly like
/// token 0 until that position is funded — after which this simulator can no longer build for it.
fn cmd_gen_send(args: &[String]) {
    let balance: u64 = args
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| die("gen-send <balance> <seed> <to_slot> <amount> <snapshot> <out>"));
    let seed: u64 = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| die("bad <seed>"));
    let to: u32 = args
        .get(3)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| die("bad <to_slot>"));
    let amount: u64 = args
        .get(4)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| die("bad <amount>"));
    let snapshot_path = args
        .get(5)
        .map(String::as_str)
        .unwrap_or("channel_snapshot.json");
    let out = args
        .get(6)
        .map(String::as_str)
        .unwrap_or("send_payload.json");
    let token_slot: u8 = args
        .get(7)
        .map(|s| s.parse().unwrap_or_else(|_| die("bad [token_slot]")))
        .unwrap_or(0);

    // Reconstruct the delegate exactly as gen-contribution created it.
    // SECURITY: must go through the SAME single birth point `keys_for` that `gen-contribution`
    // uses, or this reconstruction silently yields a different identity under `KeyProvenance::
    // Master` and the `pk_g` lookup below fails closed (or worse, matches the wrong slot).
    let keys = keys_for(seed);

    let snapshot: ChannelSnapshot = read_json(snapshot_path);
    let from = snapshot
        .members
        .iter()
        .find(|m| m.pk_g == keys.pk_g())
        .map(|m| m.slot)
        .unwrap_or_else(|| {
            die(format!(
                "seed {seed}: pk_g not found in snapshot members — join first"
            ))
        });
    // Refresh-free: the delegate's current ciphertext at the selected token position is opened by
    // DECRYPTION under its own Regev key inside `build_send_token_decrypted` — the canonical zero
    // (A-1), a deposit-imported sum, a received transfer or a previous drip's `after` are all
    // spendable directly. `<balance>` is kept as a fail-closed cross-check: the caller's stated
    // balance and the proven (decrypted) balance must be the same value, so a stale view can never
    // silently draft a spend out of a differently funded slot.
    let cur_ct = &snapshot.state.balance_state.enc_balances[from as usize][token_slot as usize];
    let decrypted =
        intmax3_zkp::regev::decrypt_amount(&keys.regev_sk, cur_ct).unwrap_or_else(|e| {
            die(format!(
                "slot {from} token {token_slot}: cannot decrypt: {e}"
            ))
        });
    if decrypted != balance {
        die(format!(
            "slot {from} token {token_slot}: <balance> = {balance} but the slot's ciphertext \
             decrypts to {decrypted} (sent or received since the caller's view) — re-read the \
             snapshot and pass the current balance"
        ));
    }

    let nonce = intmax3_zkp::ethereum_types::bytes32::Bytes32::default();
    // SECURITY: the send's encryption randomness comes from the OS CSPRNG, NOT from `seed`.
    //
    // WHY THE BALANCE CROSS-CHECK ABOVE IS NOT SUFFICIENT. It only pins the ciphertext this
    // payload spends FROM, which stops randomness reuse ACROSS co-signed states (the second call
    // fails the check once the first payload is applied). It does NOT stop two gen-send calls made
    // against the SAME, still-untouched state: neither has been co-signed, so both pass, and with
    // a `seed`-derived RNG both would replay the same `r` for `enc_amount` and for the sender's
    // `after_ct`. Two Regev encryptions under one key with one `r` reveal the difference
    // of their plaintexts (`c2 - c2' = Δ·(m - m')`), so anyone who sees both drafted payloads
    // learns the difference of the two amounts — and, since `balance` is a CLI argument known to
    // the caller, the second amount outright. Fresh per-invocation randomness closes that.
    // (`seed` still selects the delegate IDENTITY and its genesis witness, which is what this
    // stateless browser simulator actually needs to be deterministic about.)
    let mut rng = StdRng::from_seed(fresh_seed32());
    let BuiltSend {
        payload,
        new_balance,
        ..
    } = build_send_token_decrypted(
        &keys, &snapshot, from, to, token_slot, amount, nonce, LEVEL, &mut rng,
    )
    .unwrap_or_else(|e| die(e));
    // Emit the SLIM wire shape (detail2 §M-1) — the batch path's native format; ~50-100x smaller
    // than the fat SendPayload at high membership (no state / member list / record).
    write_json(out, &payload.to_slim());
    println!(
        "built SLIM send {from}→{to} amount {amount} token {token_slot} (new balance {new_balance}) → {out} (proof generated, stateless)"
    );
}

fn cmd_add_genesis_sig(args: &[String]) {
    let sig_path = args
        .get(1)
        .unwrap_or_else(|| die("needs <browser_sig.json>"));
    let out_path = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("channel_snapshot.json");
    let sig: MemberSignature = read_json(sig_path);
    let mut state = load_state();
    add_signature(&mut state.snapshot.state, sig);
    verify_all_signatures(
        &state.snapshot.record,
        &state.snapshot.members,
        &state.snapshot.state,
    )
    .unwrap_or_else(|e| die(format!("genesis not fully/validly signed: {e}")));
    save_state(&state);
    write_json(out_path, &state.snapshot);
    println!("genesis fully signed → {out_path}. Browser: wallet_import_channel(<{out_path}>).");
}

/// usage: send <from> <to> <amount> [out.json] [token_slot]
/// `token_slot` (OPTIONAL, default 0 = the genesis token) is the LOCAL token position to move
/// (multitoken §N-3); it is signed into the IMPA-v2 digest and enforced by every verifier.
/// Refresh-free: the sender's current ciphertext at the position is opened by DECRYPTION under
/// its own Regev key (`build_send_token_decrypted`), so a position credited homomorphically (L1
/// deposit import, incoming transfer) or just spent by a previous send is spendable directly —
/// no `refresh` and no reproducible witness required.
fn cmd_send(args: &[String]) {
    let from: u32 = args
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| die("send <from> <to> <amount> [out.json] [token_slot]"));
    let to: u32 = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| die("bad <to>"));
    let amount: u64 = args
        .get(3)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| die("bad <amount>"));
    let out_path = args.get(4).map(String::as_str).unwrap_or("payload.json");
    let token_slot: u8 = args
        .get(5)
        .map(|s| s.parse().unwrap_or_else(|_| die("bad [token_slot]")))
        .unwrap_or(0);
    let mut state = load_state();

    let cm = state
        .controlled
        .iter()
        .find(|c| c.slot == from)
        .unwrap_or_else(|| die(format!("slot {from} is not a CLI-controlled member")));
    let keys = keys_for(cm.keygen_seed);

    // SECURITY: the send's own encryption randomness comes from the OS CSPRNG, NOT from a
    // per-sender constant. A fixed seed was safe only while every CLI member sent at most once;
    // a repeat sender (e.g. the testnet ITX faucet member) would otherwise encrypt two different
    // plaintexts under the SAME `r`, which reveals their difference. Nondeterministic by design —
    // nothing downstream depends on byte-identical send payloads.
    let mut rng = StdRng::from_seed(fresh_seed32());
    let nonce = intmax3_zkp::ethereum_types::bytes32::Bytes32::default();
    let BuiltSend {
        payload,
        new_balance,
        ..
    } = build_send_token_decrypted(
        &keys,
        &state.snapshot,
        from,
        to,
        token_slot,
        amount,
        nonce,
        LEVEL,
        &mut rng,
    )
    .unwrap_or_else(|e| die(e));

    // Bookkeeping only: the SENT position's store witness (if any) no longer opens its new
    // ciphertext (the send's `after_ct` randomness is not recorded). The next send decrypts the
    // position again, so nothing is blocked. Balance commits on finalize.
    if let Some(c) = state.controlled.iter_mut().find(|c| c.slot == from) {
        invalidate_witness(c, token_slot, new_balance);
    }
    save_state(&state);
    write_json(out_path, &payload);
    println!(
        "built send {from}→{to} amount {amount} (token slot {token_slot}) → {out_path} (proof generated). Now collect co-signatures."
    );
}

/// `cosign-partial <payload.json> <out_partial.json>` — the CLUSTER half-step: run the full
/// co-sign gate, sign the successor with THIS host's slot(s) only, and emit those signatures for
/// the other cluster hosts WITHOUT advancing the head. The anti-equivocation ledger records the
/// signature exactly as `cosign` does, so this host can never later sign a sibling successor of
/// the same head even if the cluster round stalls.
fn cmd_cosign_partial(args: &[String]) {
    let in_path = args
        .get(1)
        .unwrap_or_else(|| die("cosign-partial <payload.json> <out_partial.json>"));
    let out_path = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("partial_cosign.json");
    let mut state = load_state();
    let payload: SendPayload = read_send_payload(in_path, &state.snapshot);
    let mut next_state = cosign_gate(&state, &payload);
    let slots = cluster_sign_slots(&state);
    let record = state.snapshot.record.clone();
    let controlled: Vec<ControlledMember> = state
        .controlled
        .iter()
        .filter(|c| slots.contains(&c.slot))
        .cloned()
        .collect();
    let mut signatures = Vec::new();
    for member in &controlled {
        let signature = ledgered_state_signature(
            &mut state,
            &record,
            member,
            &next_state,
            StateSigningPurpose::InChannelSend,
            None,
        )
        .unwrap_or_else(|error| die(error));
        add_signature(&mut next_state, signature.clone());
        signatures.push(signature);
    }
    // Persist the ledger entries (NOT the head).
    save_state(&state);
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct PartialCosign {
        prev_digest: Bytes32,
        next_digest: Bytes32,
        slots: Vec<u32>,
        signatures: Vec<MemberSignature>,
    }
    write_json(
        out_path,
        &PartialCosign {
            prev_digest: next_state.prev_digest,
            next_digest: next_state.digest,
            slots: slots.clone(),
            signatures,
        },
    );
    println!(
        "partial co-sign → {out_path}: slots {slots:?} signed successor {} (head NOT advanced; need 0..{})",
        next_state.digest.to_hex(),
        record.member_count
    );
}

/// `cosign-merge <payload.json> <signatures.json> <out_state.json>` — the CLUSTER assembly step:
/// re-run the co-sign gate on the SAME payload, verify every pooled signature individually
/// (registered pk_g at its slot, Falcon over the recomputed digest), and — only when all
/// `member_count` slots are present — adopt the N-of-N head exactly as `cosign` would. Otherwise
/// the head is untouched and the missing slots are reported as JSON on stdout with exit code 3,
/// so the relay can drive the missing-signature warning without parsing free text.
fn cmd_cosign_merge(args: &[String]) {
    let in_path = args
        .get(1)
        .unwrap_or_else(|| die("cosign-merge <payload.json> <signatures.json> <out_state.json>"));
    let sigs_path = args
        .get(2)
        .unwrap_or_else(|| die("cosign-merge <payload.json> <signatures.json> <out_state.json>"));
    let out_path = args
        .get(3)
        .map(String::as_str)
        .unwrap_or("cosigned_state.json");
    let mut state = load_state();
    let payload: SendPayload = read_send_payload(in_path, &state.snapshot);
    let mut next_state = cosign_gate(&state, &payload);
    // Accept either a bare array of `MemberSignature`s or an object carrying `signatures`.
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum SigInput {
        Bare(Vec<MemberSignature>),
        Wrapped { signatures: Vec<MemberSignature> },
    }
    let signatures: Vec<MemberSignature> = match read_json::<SigInput>(sigs_path) {
        SigInput::Bare(v) => v,
        SigInput::Wrapped { signatures } => signatures,
    };
    let record = state.snapshot.record.clone();
    for sig in signatures {
        intmax3_zkp::wallet_core::verify_member_signature(&record, &next_state, &sig)
            .unwrap_or_else(|e| {
                die(format!(
                    "rejecting pooled signature for slot {}: {e}",
                    sig.member_slot
                ))
            });
        add_signature(&mut next_state, sig);
    }
    let present: Vec<u8> = next_state
        .member_signatures
        .iter()
        .map(|s| s.member_slot)
        .collect();
    let missing: Vec<u8> = (0..record.member_count)
        .filter(|slot| !present.contains(slot))
        .collect();
    if !missing.is_empty() {
        println!(
            "{}",
            serde_json::json!({ "complete": false, "present": present, "missing": missing })
        );
        std::process::exit(3);
    }
    adopt_cosigned_head(&mut state, next_state, out_path, &payload);
}

fn cmd_cosign(args: &[String]) {
    let in_path = args
        .get(1)
        .unwrap_or_else(|| die("cosign <payload_or_state.json> <out>"));
    let out_path = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("cosigned_state.json");
    let mut state = load_state();

    // SECURITY: require a SendPayload (which carries the ChannelTx + E-1 proof) so EVERY cosigner
    // re-verifies the transition before signing — never sign a bare state we did not validate.
    let payload: SendPayload = read_send_payload(in_path, &state.snapshot);
    let mut next_state = cosign_gate(&state, &payload);

    // CHECK-AND-SIGN (detail2 §3.1): each member signs the next state ONLY IF its settled_tx_chain
    // matches the held intmax balance backing (invariant across in-channel sends, so the genesis
    // attestation backs every in-channel state). Fail-closed — refuse otherwise.
    // SECURITY (§F-1): the deposit backing is anchored at GENESIS (create_channel co-signs only if
    // backed). Ongoing transitions are validated in `cosign_gate` (verify_send_transition: real
    // E-1 + conservation), and a send legitimately ADVANCES settled_tx_chain once inter-channel
    // transfers exist — so re-checking it against the FIXED genesis backing here is wrong (it
    // would reject every state after the first inter-channel send). The backing holds inductively
    // from the backed genesis through validated, conservation-preserving transitions;
    // reconciliation against the deposit is the close/settlement step. (Same rationale as
    // cosign-inter-transfer.)
    ledger_sign_all_controlled(
        &mut state,
        &mut next_state,
        StateSigningPurpose::InChannelSend,
        None,
    );
    // DEMO: advance this CLI member's stored head to the just-cosigned state so SEQUENTIAL sends
    // work (single-host deployment: this process holds every cosigner slot, so the state IS
    // N-of-N here). The cluster deployment splits this into `cosign-partial` + `cosign-merge`.
    adopt_cosigned_head(&mut state, next_state, out_path, &payload);
}

/// Batched co-sign (abstract2-1 §3.2b): `cosign-batch <batch_payloads.json> <out>` where the input
/// is a JSON ARRAY of `SendPayload`s all anchored at the CURRENT head. Every payload is verified
/// with the full solo pipeline (`verify_send_transition`: E-1 proof, A11 sender sig, structural
/// fold) — IN PARALLEL, since the K verifications are independent — then the canonical batch state
/// is built (`build_batch_next_state`: R1 single-debit, debits-then-credits fold, D3 budget) and
/// co-signed once. ONE state_version bump for K transfers.
/// Input formats (detail2 §M-1/§M-4):
///   - MANIFEST (streaming, K-independent memory): `{"files": ["spool/a.json", …]}` — each file one
///     `SlimSendPayload`. Parsed + verified in bounded-size chunks; after a chunk verifies, only
///     the ~8 KB `BatchTxApply` residues are retained and the proofs are dropped.
///   - LEGACY array of fat `SendPayload`s — converted to slim in memory (small-K back-compat).
fn cmd_cosign_batch(args: &[String]) {
    let in_path = args
        .get(1)
        .unwrap_or_else(|| die("cosign-batch <manifest.json|batch_payloads.json> <out>"));
    let out_path = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("batch_cosigned.json");
    let mut state = load_state();
    let head = state.snapshot.state.clone();

    #[derive(Deserialize)]
    struct BatchManifest {
        files: Vec<String>,
    }

    use rayon::prelude::*;
    // Per-BATCH one-time work (do NOT pay per tx): the 1024-entry Regev pk array (one clone per
    // member) and its authenticity check against the record's regev_pk_root (F9-A). Our snapshot's
    // member set was verified when it was written, but the root re-check is cheap once per batch.
    let regev_pks = regev_pks_array(&state.snapshot.members);
    verify_regev_pk_root(&state.snapshot.record, &regev_pks)
        .unwrap_or_else(|e| die(format!("regev_pk_root mismatch: {e:?}")));
    // Verify one slim tx against the head, with the CLI-recipient decryption check (same
    // belt-and-braces accounting check cmd_cosign runs) — members/record are OUR OWN snapshot's.
    let verify_one = |tag: &str, slim: &SlimSendPayload| -> Result<(), String> {
        // SECURITY (review C02): public verification first; decrypt only an authenticated tx
        // addressed to a CLI slot.
        match state
            .controlled
            .iter()
            .find(|c| c.slot == slim.recipient_index)
        {
            Some(c) => {
                let keys = keys_for(c.keygen_seed);
                verify_slim_send_tx_as_recipient(
                    &head,
                    &state.snapshot.record,
                    &state.snapshot.members,
                    &regev_pks,
                    slim,
                    LEVEL,
                    &keys.regev_sk,
                )
                .map(|_amount| ())
            }
            None => verify_slim_send_tx(
                &head,
                &state.snapshot.record,
                &state.snapshot.members,
                &regev_pks,
                slim,
                LEVEL,
                None,
                None,
            ),
        }
        .map_err(|e| format!("{tag}: transition invalid: {e}"))
    };

    // Barrier-free pipeline: one flat par_iter over the manifest. Rayon runs at most
    // `num_threads` tasks at once and each task holds ONE parsed payload at a time, so peak
    // memory stays O(threads × payload) with no idle cores at chunk boundaries (the old
    // chunks-of-8 join let the fast core drain and wait on the slow one every chunk).
    let raw = fs::read_to_string(in_path).unwrap_or_else(|e| die(format!("read {in_path}: {e}")));
    let applies: Vec<BatchTxApply>;
    let k: usize;
    let receipt_ids: Vec<String>;
    if let Ok(manifest) = serde_json::from_str::<BatchManifest>(&raw) {
        if manifest.files.is_empty() {
            die("cosign-batch: empty batch");
        }
        k = manifest.files.len();
        let result: Result<Vec<(BatchTxApply, Vec<String>)>, String> = manifest
            .files
            .par_iter()
            .map(|f| {
                let bytes = fs::read(f).map_err(|e| format!("{f}: read: {e}"))?;
                let slim = SlimSendPayload::from_wire_or_json(&bytes)
                    .map_err(|e| format!("{f}: parse: {e}"))?;
                verify_one(f, &slim)?;
                Ok((
                    BatchTxApply::from(&slim),
                    vec![
                        send_receipts::canonical_id(&slim),
                        hex::encode(Sha256::digest(&bytes)),
                    ],
                ))
                // the parsed SlimSendPayload (and its proofs) drops here; only the residue survives
            })
            .collect();
        let verified = result.unwrap_or_else(|e| die(format!("cosign-batch rejected: {e}")));
        receipt_ids = verified.iter().flat_map(|(_, ids)| ids.clone()).collect();
        applies = verified.into_iter().map(|(apply, _)| apply).collect();
    } else {
        // LEGACY: a JSON array of fat SendPayloads.
        let payloads: Vec<SendPayload> = read_json(in_path);
        if payloads.is_empty() {
            die("cosign-batch: empty batch");
        }
        k = payloads.len();
        let errors: Vec<String> = payloads
            .par_iter()
            .enumerate()
            .filter_map(|(i, p)| verify_one(&format!("payload[{i}]"), &p.to_slim()).err())
            .collect();
        if !errors.is_empty() {
            die(format!("cosign-batch rejected: {}", errors.join("; ")));
        }
        receipt_ids = payloads
            .iter()
            .map(|p| send_receipts::canonical_id(&p.to_slim()))
            .collect();
        applies = payloads
            .iter()
            .map(|p| BatchTxApply::from(&p.to_slim()))
            .collect();
    }

    let mut next_state = build_batch_next_state(&head, &applies)
        .unwrap_or_else(|e| die(format!("batch build: {e}")));

    // N-of-N co-sign for all CLI-controlled slots (same §F-1 rationale as cmd_cosign: backing is
    // anchored at genesis; per-state re-checks would wrongly reject post-inter-channel states).
    ledger_sign_all_controlled(
        &mut state,
        &mut next_state,
        StateSigningPurpose::InChannelBatch,
        None,
    );
    let next_version = next_state.balance_state.state_version;

    // Advance + republish head (same head-sync rationale as cmd_cosign).
    send_receipts::record(&mut state, &next_state, &receipt_ids);
    state.snapshot.state = next_state;
    save_state(&state);
    write_json("channel_snapshot.json", &state.snapshot);
    write_json(out_path, &state.snapshot.state);
    println!(
        "batch co-signed {k} txs in ONE state transition → {out_path} (state_version {next_version})"
    );
}

/// Co-sign a balance-REFRESH payload (a delegate/member re-encrypting its own slot to clean digits
/// so it can send again after receiving). Each member re-verifies the value-preserving refresh
/// transition before signing; the head advances + is published exactly like cmd_cosign.
fn cmd_cosign_refresh(args: &[String]) {
    let in_path = args
        .get(1)
        .unwrap_or_else(|| die("cosign-refresh <payload.json> <out>"));
    let out_path = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("cosigned_state.json");
    let mut state = load_state();
    let payload: RefreshPayload = read_refresh_payload(in_path, &state.snapshot);
    let mut next_state = payload.proposed_next_state.clone();
    if next_state.prev_digest != state.snapshot.state.digest {
        die("payload does not extend the current head");
    }
    verify_refresh_transition(
        &state.snapshot.state,
        &state.snapshot.record,
        &payload,
        LEVEL,
    )
    .unwrap_or_else(|e| die(format!("refresh transition invalid: {e}")));
    // SECURITY (§F-1): backing is anchored at GENESIS; the refresh transition is validated just
    // above (verify_refresh_transition: value-preserving). A refresh preserves
    // settled_tx_chain, but that chain may already have ADVANCED from a prior inter-channel
    // send, so it no longer equals the fixed genesis backing — re-checking it here would
    // wrongly reject. Plain N-of-N; same rationale as cmd_cosign / cosign-inter-transfer.
    ledger_sign_all_controlled(
        &mut state,
        &mut next_state,
        StateSigningPurpose::BalanceRefresh,
        None,
    );
    state.snapshot.state = next_state;
    save_state(&state);
    write_json("channel_snapshot.json", &state.snapshot);
    write_json(out_path, &state.snapshot.state);
    println!(
        "balance-refresh co-signed for slot {} (head advanced).",
        payload.member_index
    );
}

fn cmd_cosign_inter_transfer(args: &[String]) {
    recover_pending_inter_transfers();
    let request_ids: Vec<_> = args
        .iter()
        .filter_map(|arg| arg.strip_prefix("--producer-request-id="))
        .collect();
    if request_ids.len() > 1
        || request_ids.first().is_some_and(|id| {
            id.is_empty()
                || id.len() > 256
                || !id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        })
    {
        die("--producer-request-id must be one nonempty canonical operation id");
    }
    let producer_request_id = request_ids.first().map(|id| (*id).to_string());
    let payload_path = args.get(1).unwrap_or_else(|| {
        die("cosign-inter-transfer <debit_payload.json> <descriptor.json> <out.json>")
    });
    let desc_path = args.get(2).unwrap_or_else(|| {
        die("cosign-inter-transfer <debit_payload.json> <descriptor.json> <out.json>")
    });
    let out_path = args
        .get(3)
        .map(String::as_str)
        .unwrap_or("inter_transfer.json");

    // ---- Load A's COMMITTED head (this process's own cli_state). ----
    let mut a_state = load_state();
    let payload: InterChannelDebitPayload = read_debit_payload(payload_path, &a_state.snapshot);
    let descriptor: InterChannelTransferDescriptor = read_json(desc_path);

    verify_inter_channel_descriptor_matches_debit(&payload, &descriptor)
        .unwrap_or_else(|e| die(format!("inter-channel descriptor/debit mismatch: {e}")));

    // Every outgoing inter-channel debit consumes a base sent-tx slot. Receiving/importing can
    // advance the channel small-block counter without changing this cursor, so the IMI3-bound
    // explicit nonce is checked against the persisted base witness before any member signs.
    let backing: ChannelBacking = read_private_json(BACKING_FILE);
    guard_outgoing_base_nonce(
        &backing,
        descriptor.inter_channel_tx.base_nonce,
        "REFUSING inter-channel debit before co-signing",
    );

    // The descriptor must describe a transfer OUT of THIS channel (A) — defense in depth before the
    // gates run; A is the source.
    if descriptor.source_channel_id.as_u64() != channel_id_env() as u64 {
        die(format!(
            "descriptor.source_channel_id ({}) != this (source) channel {} — refusing",
            descriptor.source_channel_id.as_u64(),
            channel_id_env()
        ));
    }
    // The destination MUST be a DIFFERENT channel than the source: dest == source would resolve the
    // sibling B-state to A's own cli_state, and the B-write would clobber the A spent-ledger entry
    // (a self-transfer is meaningless here anyway). Reject before any state is loaded/written.
    if descriptor.destination_channel_id.as_u64() == channel_id_env() as u64 {
        die(format!(
            "descriptor.destination_channel_id ({}) == source channel — inter-channel transfer needs a DIFFERENT destination; refusing",
            descriptor.destination_channel_id.as_u64()
        ));
    }

    // Acquire B and check its recovery barrier BEFORE releasing any A signature. B is only read:
    // its lock is held while its credit is validated in memory and released before A commits.
    let (mut b_state, b_process_lock) =
        load_sibling_dest_state(descriptor.destination_channel_id.as_u64());
    // B's keys are derived for B's own (chain, Rollup, channel): every read-only check of B that
    // decrypts B's balances runs inside `with_sibling_key_derivation`. A's signing stays outside.
    let b_dir_for_keys = PathBuf::from(format!(
        "../ch{}",
        descriptor.destination_channel_id.as_u64()
    ));
    let b_channel_id = u32::try_from(descriptor.destination_channel_id.as_u64())
        .unwrap_or_else(|_| die("destination channel id does not fit u32"));
    with_sibling_key_derivation(&b_dir_for_keys, b_channel_id, || {
        deposit_capacity::check_candidates(
            &b_state,
            descriptor.inter_channel_tx.token_index,
            descriptor.amount,
            &[descriptor.recipient_slot],
            None,
            true,
        )
    })
    .unwrap_or_else(|error| {
        die(format!(
            "destination credit preflight before source signing: {error}"
        ))
    });

    // SPENT LEDGER (A side, TM-16 obligation 1): refuse a debit whose token-FREE replay identity
    // was already debited out of A (single-use on the source, across ALL token relabelings of the
    // same deltas — see `CliState::spent_tx_identities`).
    let replay_identity = descriptor
        .inter_channel_tx
        .replay_identity()
        .unwrap_or_else(|e| die(format!("descriptor replay_identity: {e}")));
    if a_state.spent_tx_identities.contains(&replay_identity) {
        die(format!(
            "REFUSING: inter-channel tx identity {} already debited from channel A (replay) — fail-closed",
            replay_identity.to_hex()
        ));
    }

    // ================= LEG A (in memory): co-sign the post-debit head, extending A's REAL head.
    // ==== The proposed next state MUST extend A's COMMITTED head digest — not a request-body
    // blob.
    if payload.proposed_next_state.prev_digest != a_state.snapshot.state.digest {
        die("debit payload does not extend channel A's committed head");
    }
    // FAIL-CLOSED: re-verify the REAL E-2 + the send transition against A's TRUSTED head + record.
    verify_inter_channel_send_transition_with_lookup(
        &a_state.snapshot.state,
        &a_state.snapshot.record,
        &payload,
        LEVEL,
        &SiblingDirMemberLookup,
    )
    .unwrap_or_else(|e| die(format!("inter-channel send transition invalid: {e}")));

    let mut a_head = payload.proposed_next_state.clone();
    // SECURITY (hunt-2 O-1): the settled-tx accumulator root is part of the signed head and no
    // transition verifier checks it for a debit; this is the only check. It runs BEFORE the
    // first signature, so a head with a wrong root is never signed at all, and (hunt-3 H4-01)
    // BEFORE the exit-kit proposal is emitted: a proposal gets a producer block staged, so a
    // proposal the signing run would refuse must never leave this command.
    let a_settled_tx_accumulator =
        source_accumulator_after_debit(&a_state, descriptor.tx_hash, &a_head);
    if propose_exit_kit_requested(args) {
        emit_exit_kit_proposal(serde_json::json!({
            "kind": "interChannelDebit",
            "proposedState": payload.proposed_next_state,
            "debitPayload": payload,
            "descriptor": descriptor,
        }));
    }

    ledger_sign_all_controlled(
        &mut a_state,
        &mut a_head,
        StateSigningPurpose::InterChannelDebit,
        None,
    );
    // Authoritative N-of-N gate under A's OWN record. `a_head` is now the ONLY a_signed_state the
    // credit leg will ever see — built here, never from a request body.
    verify_all_signatures(&a_state.snapshot.record, &a_state.snapshot.members, &a_head)
        .unwrap_or_else(|e| die(format!("inter-debit a_head not N-of-N co-signed: {e}")));

    // CONSERVATION (A side, full u64 precision, per token — TM-6): A's fund decreased by
    // EXACTLY descriptor.amount at the LOCAL slot A's registry resolves for the descriptor's
    // BASE token_index, and at NO other position (belt-and-braces over the witness's
    // ensure_funds_unchanged_except).
    let amt256 = intmax3_zkp::wallet_core::u64_to_u256(descriptor.amount);
    let a_token_slot = resolve_local_token_slot(
        &a_state.snapshot.state.balance_state,
        descriptor.inter_channel_tx.token_index,
    )
    .unwrap_or_else(|e| die(format!("A-side token resolution: {e}")));
    for t in 0..a_head.channel_fund.amounts.len() {
        let (before, after) = (
            a_state.snapshot.state.channel_fund.amounts[t],
            a_head.channel_fund.amounts[t],
        );
        let ok = if t == a_token_slot {
            after + amt256 == before
        } else {
            after == before
        };
        if !ok {
            die(format!(
                "conservation check FAILED: A channel_fund position {t} did not move by exactly \
                 the expected delta (token slot {a_token_slot}, amount {})",
                descriptor.amount
            ));
        }
    }

    // LEG B (in memory ONLY): validate the destination's credit.
    // Owner decision 2026-12-18: the destination imports a credit only after the source block
    // is posted on L1, so nothing of B is signed or changed here. B's credit is built and
    // checked against B's CURRENT head so that a transfer B would refuse never debits A; the
    // signing happens later in `cosign-inter-credit`, which re-derives everything from B's then
    // current head and from the pending-credit package written below, and trusts neither.
    let trusted_a_record = a_state.snapshot.record.clone();
    with_sibling_key_derivation(&b_dir_for_keys, b_channel_id, || {
        inter_credit::build_checked_inter_credit(
            &mut b_state,
            &descriptor,
            &a_head,
            &trusted_a_record,
        )
    })
    .unwrap_or_else(|error| die(error));

    // Source evidence the destination will require (hunt-2 T1-5), checked now by B's own
    // context so an unregistered or unfunded source is refused before its debit commits. The
    // debit leg above verified and anchored A's pre-sign kit in this process; B reads A's L1
    // registration itself, from B's own rollup context. The posted-block rule is NOT checked
    // here: the block does not exist yet, and waiting for it is phase 2's business.
    let a_debit_kit = a_state
        .prepared_exit_kit_receipt
        .as_ref()
        .filter(|_| a_state.prepared_exit_kit_receipt_verified)
        .map(|prepared| prepared.receipt.clone())
        .unwrap_or_else(|| {
            die("inter-channel transfer REFUSED: the source debit has no verified pre-sign exit kit in this process")
        });
    {
        let b_dir = std::path::PathBuf::from(format!(
            "../ch{}",
            descriptor.destination_channel_id.as_u64()
        ));
        let (b_chain_id, b_rollup, _) = signer_exit_kit_context_at(&b_state, &b_dir)
            .unwrap_or_else(|error| die(format!("inter-channel transfer REFUSED: {error}")));
        if (b_chain_id, b_rollup) != (a_debit_kit.chain_id, a_debit_kit.rollup) {
            die("inter-channel transfer REFUSED: source and destination are not on one Rollup");
        }
        if a_debit_kit.source_signed_head_digest != a_head.digest {
            die(
                "inter-channel transfer REFUSED: the source exit kit was verified for another head",
            );
        }
        let l1_member_set_commitment =
            CastExitKitL1View::open(&signer_rpc(), b_chain_id, b_rollup)
                .and_then(|l1| l1.registered_member_set_commitment(trusted_a_record.channel_id))
                .unwrap_or_else(|error| {
                    die(format!(
                        "inter-channel transfer REFUSED: cannot read the source channel's L1 registration: {error}"
                    ))
                });
        verify_inter_channel_credit_source_evidence(
            &a_head,
            &trusted_a_record,
            l1_member_set_commitment,
            (
                a_debit_kit.channel_id,
                a_debit_kit.settled_tx_chain,
                a_debit_kit.token_funds_digest,
            ),
            a_debit_kit.backing_processed_send_block_number,
            a_debit_kit.backing_anchor_block_number,
            &a_debit_kit.backing_root_anchor,
        )
        .unwrap_or_else(|error| die(format!("inter-channel transfer REFUSED: {}", error.0)));
    }
    // The destination verifies the source's kit itself in phase 2: hand it the exact envelope
    // this process archived before the first source signature.
    let a_debit_kit_envelope: serde_json::Value = {
        let bytes = read_bounded_regular_file(
            &exit_kit_receipt_archive_path(&a_debit_kit),
            MAX_PUBLIC_BACKING_ENVELOPE_BYTES as u64,
            "archived source pre-sign exit-kit envelope",
        )
        .unwrap_or_else(|error| die(error));
        if sha256_bytes(&bytes) != a_debit_kit.archive_sha256 {
            die("archived source pre-sign exit kit does not match its SHA-256 receipt");
        }
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|error| die(format!("parse archived source exit kit: {error}")))
    };
    // B was read and checked only; release it before the source commits.
    drop(b_state);
    drop(b_process_lock);

    // ================= COMMIT (source leg only): durable roll-forward.
    // The PREPARED journal holds A's complete post-state and the pending-credit package and is
    // fsynced before A moves. A crash after the replacement is recovered by
    // `recover-inter-transfers`; no later mutation of A can run first because every command's
    // prelude invokes it. B is not touched: its credit is `cosign-inter-credit`'s to sign.
    adopt_head_with_exit_kit_receipts(&mut a_state, a_head.clone());
    a_state.snapshot.settled_tx_accumulator = a_settled_tx_accumulator;
    a_state.spent_tx_identities.insert(replay_identity);
    let pending_credit = inter_credit::PendingInterCredit::new(
        producer_request_id,
        descriptor.clone(),
        payload.clone(),
        a_head.clone(),
        trusted_a_record,
        a_debit_kit_envelope,
    );
    let result = inter_credit::commit_source_debit(&a_state, replay_identity, pending_credit);
    // Recovery always publishes the canonical API artifact name. Preserve a caller's additional
    // explicit output path as a convenience only after the source commit is durable.
    if out_path != "inter_transfer.json" {
        write_json(out_path, &result);
    }

    let a_signed: Vec<u8> = a_head
        .member_signatures
        .iter()
        .map(|s| s.member_slot)
        .collect();
    println!(
        "inter-channel DEBIT committed: channel {} → channel {} slot {}, amount {}. A debited \
         (sigs {a_signed:?}, tx recorded in A spent ledger). The credit is PENDING: channel {} \
         imports it with cosign-inter-credit once the source block is posted on L1 (package \
         ../ch{}/{}/). tx_hash {} → {out_path}.",
        descriptor.source_channel_id.as_u64(),
        descriptor.destination_channel_id.as_u64(),
        descriptor.recipient_slot,
        descriptor.amount,
        descriptor.destination_channel_id.as_u64(),
        descriptor.destination_channel_id.as_u64(),
        inter_credit::PENDING_INTER_CREDIT_DIR,
        descriptor.tx_hash.to_hex()
    );
}

/// Burn-send co-sign: the DEBIT leg of an inter-channel transfer to `BURN_CHANNEL_ID` (partial
/// withdrawal). Identical to the first half of `cmd_cosign_inter_transfer` but with NO credit leg
/// (the burn channel is unregisterable → the phantom credit is unclaimable). Persists
/// `last_burn.json`, the burn's L1 withdrawal leaf as derived at co-sign time.
fn cmd_cosign_burn_send(args: &[String]) {
    let payload_path = args.get(1).unwrap_or_else(|| {
        die("cosign-burn-send <debit_payload.json> <descriptor.json> <out.json>")
    });
    let desc_path = args.get(2).unwrap_or_else(|| {
        die("cosign-burn-send <debit_payload.json> <descriptor.json> <out.json>")
    });
    let out_path = args
        .get(3)
        .map(String::as_str)
        .unwrap_or("burn_cosigned.json");

    let mut a_state = load_state();
    let payload: InterChannelDebitPayload = read_debit_payload(payload_path, &a_state.snapshot);
    let descriptor: InterChannelTransferDescriptor = read_json(desc_path);

    // P0-7: bind descriptor economics to the E-2-proved payload BEFORE any member signature or
    // channel debit. In particular, `descriptor.amount = X+1` with an honest proof for X dies here.
    verify_inter_channel_descriptor_matches_debit(&payload, &descriptor)
        .unwrap_or_else(|e| die(format!("burn descriptor/debit mismatch: {e}")));

    // P2-4: a partial-withdrawal leaf is provable only if its Tx nonce names an EMPTY position in
    // the base account's sent-tx tree and is exactly the base private state's next nonce. Checking
    // only the channel small-block counter hid divergence until after an irreversible channel
    // debit. This reads the witness paired with `channel_attestation.bin`; it is not a best-effort
    // local replay ledger.
    let backing: ChannelBacking = read_private_json(BACKING_FILE);
    let burn_nonce = descriptor.inter_channel_tx.base_nonce;
    guard_outgoing_base_nonce(
        &backing,
        burn_nonce,
        "burn nonce guard: REFUSING before co-signing/debiting because the withdrawal would be \
         unprovable",
    );

    if descriptor.source_channel_id.as_u64() != channel_id_env() as u64 {
        die(format!(
            "descriptor.source_channel_id ({}) != this channel {} — refusing",
            descriptor.source_channel_id.as_u64(),
            channel_id_env()
        ));
    }

    // TM-16 obligation 1: the burn spent ledger keys on the token-FREE replay identity too (a
    // burn is the debit leg of an inter-channel send; same cross-token relabel surface).
    let burn_replay_identity = descriptor
        .inter_channel_tx
        .replay_identity()
        .unwrap_or_else(|e| die(format!("burn descriptor replay_identity: {e}")));
    if a_state.spent_tx_identities.contains(&burn_replay_identity) {
        die(format!(
            "REFUSING: burn tx identity {} already debited (replay) — fail-closed",
            burn_replay_identity.to_hex()
        ));
    }

    if payload.proposed_next_state.prev_digest != a_state.snapshot.state.digest {
        die("burn debit payload does not extend channel's committed head");
    }

    verify_inter_channel_send_transition_with_lookup(
        &a_state.snapshot.state,
        &a_state.snapshot.record,
        &payload,
        LEVEL,
        &SiblingDirMemberLookup,
    )
    .unwrap_or_else(|e| die(format!("burn send transition invalid: {e}")));

    let mut a_head = payload.proposed_next_state.clone();
    // SECURITY (hunt-2 O-1, hunt-3 H4-01): checked BEFORE the proposal is emitted and before the
    // first signature; see `cmd_cosign_inter_transfer`.
    let a_settled_tx_accumulator =
        source_accumulator_after_debit(&a_state, descriptor.tx_hash, &a_head);
    if propose_exit_kit_requested(args) {
        emit_exit_kit_proposal(serde_json::json!({
            "kind": "interChannelDebit",
            "proposedState": payload.proposed_next_state,
            "debitPayload": payload,
            "descriptor": descriptor,
        }));
    }

    ledger_sign_all_controlled(
        &mut a_state,
        &mut a_head,
        StateSigningPurpose::BurnDebit,
        None,
    );
    verify_all_signatures(&a_state.snapshot.record, &a_state.snapshot.members, &a_head)
        .unwrap_or_else(|e| die(format!("burn debit not N-of-N co-signed: {e}")));

    // CONSERVATION (per token — TM-6): the burn debits EXACTLY the LOCAL slot resolved for the
    // descriptor's BASE token_index, and no other position.
    let amt256 = intmax3_zkp::wallet_core::u64_to_u256(descriptor.amount);
    let burn_token_slot = resolve_local_token_slot(
        &a_state.snapshot.state.balance_state,
        descriptor.inter_channel_tx.token_index,
    )
    .unwrap_or_else(|e| die(format!("burn token resolution: {e}")));
    for t in 0..a_head.channel_fund.amounts.len() {
        let (before, after) = (
            a_state.snapshot.state.channel_fund.amounts[t],
            a_head.channel_fund.amounts[t],
        );
        let ok = if t == burn_token_slot {
            after + amt256 == before
        } else {
            after == before
        };
        if !ok {
            die(format!(
                "conservation check FAILED: channel_fund position {t} did not move by exactly \
                 the expected burn delta (token slot {burn_token_slot}, amount {})",
                descriptor.amount
            ));
        }
    }

    let pre_burn_settled_tx_chain = a_state.snapshot.state.balance_state.settled_tx_chain;
    adopt_head_with_exit_kit_receipts(&mut a_state, a_head.clone());
    a_state.snapshot.settled_tx_accumulator = a_settled_tx_accumulator;
    a_state.spent_tx_identities.insert(burn_replay_identity);

    // Persist burn metadata: the L1 withdrawal leaf this burn pays. `token_index` is the BASE
    // token the burn debited (multitoken §N — rides into the Withdrawal leaf).
    //
    // SECURITY: the L1 withdrawal leaf — and above all its NULLIFIER — is recorded HERE, derived
    // by the one shared `burn_withdrawal_leaf`. It is settlement-independent (F-WD-2), so it is
    // fully determined the moment the burn is co-signed; the relay matches the payout proof's
    // PI-decoded leaf against it, and `pw-finalize` independently rebuilds the co-signed `h2_tag`
    // from that leaf, so a coordinator cannot substitute a leaf between the two steps.
    let burn_tx_leaf = tx_leaf_hash(
        descriptor.source_pk_g,
        payload.inter_channel_tx.sender_delta_ct.digest(),
        descriptor.receiver_pk_g,
        Bytes32::from(descriptor.receiver_pk.poseidon_digest()),
        descriptor.receiver_delta.digest(),
    );
    let burn_aux_data = burn_descriptor(
        descriptor.source_channel_id,
        descriptor.inter_channel_tx.base_nonce,
        burn_tx_leaf,
        descriptor.receiver_pk_g,
        descriptor.inter_channel_tx.token_index,
        intmax3_zkp::wallet_core::u64_to_u256(descriptor.amount),
    );
    let burn_leaf = burn_withdrawal_leaf(
        descriptor.source_channel_id,
        descriptor.receiver_pk_g,
        descriptor.inter_channel_tx.token_index,
        descriptor.amount,
        burn_aux_data,
        descriptor.tx_v2.nonce,
    )
    .unwrap_or_else(|e| die(format!("burn withdrawal leaf: {e:?}")));
    let burn_metadata = serde_json::json!({
        "tx_hash": descriptor.tx_hash.to_hex(),
        "amount": descriptor.amount,
        "token_index": descriptor.inter_channel_tx.token_index,
        "source_pk_g": descriptor.source_pk_g.to_hex(),
        "receiver_pk_g": descriptor.receiver_pk_g.to_hex(),
        "sender_delta_ct_digest": payload.inter_channel_tx.sender_delta_ct.digest().to_hex(),
        "receiver_delta_ct_digest": descriptor.receiver_delta.digest().to_hex(),
        "pre_burn_settled_tx_chain": pre_burn_settled_tx_chain.to_hex(),
        "channel_id": descriptor.source_channel_id.as_u64(),
        "tx_nonce": descriptor.tx_v2.nonce,
        "base_nonce": descriptor.inter_channel_tx.base_nonce,
        "tx_leaf": burn_tx_leaf.to_hex(),
        "aux_data": burn_aux_data.to_hex(),
        "withdrawal_recipient": format!("0x{}", hex::encode(burn_leaf.recipient.to_bytes_be())),
        "withdrawal_nullifier": burn_leaf.nullifier.to_hex(),
    });
    burn_recovery::commit(&a_state, burn_metadata, out_path);
    let signed: Vec<u8> = a_head
        .member_signatures
        .iter()
        .map(|s| s.member_slot)
        .collect();
    println!(
        "burn-send co-signed: channel {} debited {} at token slot {burn_token_slot} (base index \
         {}, sigs {signed:?}). Fund: {} → {}. Burn metadata written to last_burn.json.",
        channel_id_env(),
        descriptor.amount,
        descriptor.inter_channel_tx.token_index,
        a_state.snapshot.state.channel_fund.amounts[burn_token_slot] + amt256,
        a_state.snapshot.state.channel_fund.amounts[burn_token_slot],
    );
}

fn cmd_finalize(args: &[String]) {
    let in_path = args
        .get(1)
        .unwrap_or_else(|| die("finalize <fully_signed_state.json>"));
    let next_state: ChannelState = read_json(in_path);
    let mut state = load_state();
    if next_state.prev_digest != state.snapshot.state.digest {
        die("finalized state does not extend the current head");
    }
    verify_all_signatures(&state.snapshot.record, &state.snapshot.members, &next_state)
        .unwrap_or_else(|e| die(format!("not fully/validly signed: {e}")));
    state.snapshot.state = next_state;
    verify_snapshot(&state.snapshot, None).unwrap_or_else(|e| die(e));
    // Refresh controlled balances from the new state (recipients gain; senders already updated).
    // The CLI's stored per-member scalar tracks the GENESIS token position (0); non-genesis
    // balances are displayed per token by `cmd_balance` but not witness-tracked here.
    for c in state.controlled.iter_mut() {
        let keys = keys_for(c.keygen_seed);
        if let Ok(bal) = decrypt_balance_token(&keys, &state.snapshot, c.slot, 0) {
            if bal != c.balance_amount {
                // A receive (homomorphic add): balance changed, witness no longer reproducible.
                c.balance_amount = bal;
                c.has_witness = false;
            }
        }
    }
    save_state(&state);
    println!(
        "finalized. New state_version = {}.",
        state.snapshot.state.balance_state.state_version
    );
    cmd_balance();
}

fn cmd_balance() {
    let state = load_state();
    let bs = &state.snapshot.state.balance_state;
    let token_count = bs.token_count as usize;
    for c in &state.controlled {
        let keys = keys_for(c.keygen_seed);
        // Per-token view (multitoken §N-2): every ACTIVE registry position; unused positions
        // are the canonical zero ct and decrypt to 0 under any key.
        for t in 0..token_count {
            match decrypt_balance_token(&keys, &state.snapshot, c.slot, t as u8) {
                Ok(bal) => println!(
                    "  slot {} token {} (base index {}) balance = {}{}",
                    c.slot,
                    t,
                    bs.token_registry[t],
                    bal,
                    if t == 0 {
                        format!(" (can_send={})", c.has_witness)
                    } else {
                        String::new()
                    }
                ),
                Err(e) => {
                    println!("  slot {} token {t} balance = <decrypt error: {e}>", c.slot)
                }
            }
        }
    }
}

/// usage: register-token <base_token_index> [out.json]
/// detail2 §N-1: append-only cosigned `TokenRegister` — appends the BASE-layer `token_index` at
/// local position `token_count` (header-only state change; balances/funds untouched). All
/// CLI-controlled members run the fail-closed gate (`verify_token_register_state_transition`:
/// append-exactness + full freeze + rebuild-equality, TM-1/TM-9) before signing; the head
/// advances only once the REAL N-of-N signature set verifies.
fn cmd_register_token(args: &[String]) {
    let token_index: u32 = args
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| die("register-token <base_token_index> [out.json]"));
    let out_path = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("token_register_cosigned.json");
    let mut state = load_state();

    let builder = state
        .controlled
        .first()
        .unwrap_or_else(|| die("no CLI-controlled member to propose the registration"));
    let builder_keys = keys_for(builder.keygen_seed);
    let mut proposed =
        build_token_register(&builder_keys, &state.snapshot, builder.slot, token_index)
            .unwrap_or_else(|e| die(format!("build token register: {e}")));
    if propose_exit_kit_requested(args) {
        verify_token_register_state_transition(
            &state.snapshot.state,
            &state.snapshot.record,
            &proposed,
            token_index,
        )
        .unwrap_or_else(|e| die(format!("REFUSING TO PROPOSE token register — {e}")));
        emit_exit_kit_proposal(serde_json::json!({
            "kind": "tokenRegister",
            "successor": proposed,
        }));
    }

    // Every other CLI-controlled member re-runs the gate itself, then signs (check-and-sign).
    let controlled = state.controlled.clone();
    let record = state.snapshot.record.clone();
    for c in &controlled {
        verify_token_register_state_transition(
            &state.snapshot.state,
            &record,
            &proposed,
            token_index,
        )
        .unwrap_or_else(|e| die(format!("REFUSING TO SIGN token register — {e}")));
        let sig = ledgered_state_signature(
            &mut state,
            &record,
            c,
            &proposed,
            StateSigningPurpose::TokenRegister,
            None,
        )
        .unwrap_or_else(|error| die(error));
        add_signature(&mut proposed, sig);
    }
    // Authoritative N-of-N gate before the head advances.
    verify_all_signatures(&state.snapshot.record, &state.snapshot.members, &proposed)
        .unwrap_or_else(|e| die(format!("token register not fully/validly signed: {e}")));

    adopt_head_with_exit_kit_receipts(&mut state, proposed);
    save_state(&state);
    write_json("channel_snapshot.json", &state.snapshot);
    write_json(out_path, &state.snapshot.state);
    let bs = &state.snapshot.state.balance_state;
    println!(
        "register-token OK: base token_index {token_index} registered at local slot {} \
         (token_count {}, state_version {}) → {out_path}.",
        bs.token_count - 1,
        bs.token_count,
        bs.state_version
    );
}

/// usage: refresh <slot> [token_slot] [out.json]
///
/// Balance-REFRESH a CLI-controlled member's OWN `(slot, token_slot)` position (detail2 §B-3 ×
/// multitoken §N, TM-13): re-encrypt the position's current value to a FRESH ciphertext whose
/// encryption witness this process can reconstruct later, and reset that position's
/// `pending_adds`. This is the CLI twin of the browser's `wallet_refresh`.
///
/// WHEN IT IS NEEDED. Since the refresh-free decrypted send, a position credited HOMOMORPHICALLY
/// — an L1 deposit import (`+= delta`, `pending_adds += 1`) or an incoming in-channel transfer —
/// is spendable directly (`send` decrypts it). A refresh remains the value-preserving way to
/// reset a position's digits/noise WITHOUT spending: a pure receiver approaching the 64-add
/// noise budget, or any flow that wants a locally reproducible witness.
///
/// NOTHING IS MINTED. `RefreshAir` proves `old_ct` and `new_ct` encrypt the SAME hidden value, and
/// `verify_refresh_transition` re-runs that proof plus the structural witness (only this position
/// changes, its counter resets, every other position frozen) before any signature is added. The
/// head advances only once the REAL N-of-N signature set verifies.
///
/// SECURITY — witness reproducibility. `build_refresh` hands its RNG to
/// `prove_balance_refresh_witnessed`, whose first and ONLY RNG consumption is the `encrypt_amount`
/// that produces the new ciphertext. Seeding a `StdRng` with 32 OS-random bytes and RECORDING that
/// seed therefore reconstructs the exact `AmountWitness` on a later invocation without persisting
/// unserializable key material — the same deterministic-seed model the genesis witnesses use. That
/// invariant is not assumed: it is RE-CHECKED below against the co-signed state, fail-closed, so an
/// upstream change in RNG consumption stops the command instead of silently recording a witness
/// that would fail E-1 later.
fn cmd_refresh(args: &[String]) {
    let slot: u32 = args
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| die("refresh <slot> [token_slot] [out.json]"));
    let token_slot: u8 = args
        .get(2)
        .map(|s| s.parse().unwrap_or_else(|_| die("bad [token_slot]")))
        .unwrap_or(0);
    let out_path = args
        .get(3)
        .map(String::as_str)
        .unwrap_or("refresh_cosigned.json");
    let mut state = load_state();

    let cm = state
        .controlled
        .iter()
        .find(|c| c.slot == slot)
        .unwrap_or_else(|| {
            die(format!(
                "slot {slot} is not a CLI-controlled member — only the owner of a position may \
                 refresh it (the refresh proof needs its Regev secret key)"
            ))
        });
    let keys = keys_for(cm.keygen_seed);

    let seed = fresh_seed32();
    let (payload, witness) = build_refresh(
        &keys,
        &state.snapshot,
        slot,
        token_slot,
        LEVEL,
        &mut StdRng::from_seed(seed),
    )
    .unwrap_or_else(|e| die(format!("build refresh: {e}")));

    // Fail-closed self-check: the recorded seed MUST reproduce exactly the ciphertext the refresh
    // installs, or the stored witness is worthless and every later send from this position would
    // fail E-1 with a confusing error. Cheap (one encryption) relative to the proof just built.
    let (replayed_ct, _) =
        encrypt_amount(&mut StdRng::from_seed(seed), &keys.regev_pk, witness.amount)
            .unwrap_or_else(|e| die(e));
    if replayed_ct
        != payload.proposed_next_state.balance_state.enc_balances[slot as usize]
            [token_slot as usize]
    {
        die(
            "refresh: the recorded seed does not reproduce the refreshed ciphertext — the RNG \
             consumption of prove_balance_refresh_witnessed changed. REFUSING to record an \
             unusable witness.",
        );
    }

    let mut next_state = payload.proposed_next_state.clone();
    if next_state.prev_digest != state.snapshot.state.digest {
        die("refresh does not extend the current head");
    }
    // CHECK-AND-SIGN: every CLI-controlled member re-runs the adversarial gate itself (real
    // RefreshAir verification + structural freeze) before adding its signature — the builder being
    // this same process buys the transition nothing.
    let controlled = state.controlled.clone();
    let record = state.snapshot.record.clone();
    for c in &controlled {
        verify_refresh_transition(&state.snapshot.state, &record, &payload, LEVEL)
            .unwrap_or_else(|e| die(format!("REFUSING TO SIGN refresh — {e}")));
        let sig = ledgered_state_signature(
            &mut state,
            &record,
            c,
            &next_state,
            StateSigningPurpose::BalanceRefresh,
            None,
        )
        .unwrap_or_else(|error| die(error));
        add_signature(&mut next_state, sig);
    }
    // Authoritative N-of-N gate before the head advances.
    verify_all_signatures(&state.snapshot.record, &state.snapshot.members, &next_state)
        .unwrap_or_else(|e| die(format!("refresh not fully/validly signed: {e}")));

    // Record the reconstructible witness for this position ONLY after the head is committed.
    if let Some(c) = state.controlled.iter_mut().find(|c| c.slot == slot) {
        let entry = TokenWitness {
            token_slot,
            amount: witness.amount,
            seed_hex: hex::encode(seed),
            has_witness: true,
        };
        match c
            .token_witnesses
            .iter_mut()
            .find(|w| w.token_slot == token_slot)
        {
            Some(w) => *w = entry,
            None => c.token_witnesses.push(entry),
        }
        // A refresh of position 0 REPLACES the genesis ciphertext, so the legacy `balance_seed`
        // triple is stale from here on. Retire it explicitly so no reader of the store can
        // resurrect a seed that no longer matches state.
        if token_slot == 0 {
            c.has_witness = false;
            c.balance_amount = witness.amount;
        }
    }
    state.snapshot.state = next_state.clone();
    save_state(&state);
    write_json("channel_snapshot.json", &state.snapshot);
    write_json(out_path, &next_state);
    println!(
        "refresh OK: slot {slot} token slot {token_slot} re-encrypted (value {}, state_version {}) → {out_path}. \
         The position is spendable again.",
        witness.amount, state.snapshot.state.balance_state.state_version
    );
}

/// Deploy (or refuse to deploy) the settlement stack for this channel on the chain `rpc` points at.
///
/// The script is chosen from the RPC's OWN chain id (`settlement_deploy_plan`), not from an
/// argument: anvil uses the local wallet-demo pinned-v2 manifest, every other chain gets the
/// production `DeployCloseCli.s.sol` path with a full precondition check. Usage:
///   channel_member deploy-settlement <rpc_url>
fn cmd_deploy_settlement(args: &[String]) {
    let rpc = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| die("deploy-settlement needs <rpc_url>"));

    let chain_id = rpc_chain_id(&rpc);
    let plan = settlement_deploy_plan(chain_id);
    // Observable BEFORE anything is written or broadcast: an operator (and the regression tests)
    // can see which stack this run is about to install.
    eprintln!(
        "[deploy-settlement] chain id {chain_id} → plan: {} ({})",
        plan.label(),
        plan.script()
    );
    match plan {
        SettlementDeployPlan::DevnetV2 => deploy_settlement_devnet(&rpc, chain_id),
        SettlementDeployPlan::RealChain => deploy_settlement_real(&rpc, chain_id),
    }
}

#[cfg(test)]
#[path = "channel_member/cast_number_annotation_tests.rs"]
mod cast_number_annotation_tests;

#[cfg(test)]
#[path = "channel_member/deployed_participant_prefix_tests.rs"]
mod deployed_participant_prefix_tests;

/// WHAT THESE TESTS ARE FOR (security, not mechanics). The registration record is read by three
/// deploy scripts, and until now ONE `delegate_count` field fed both the L1 registration and the
/// settlement manager. Each direction of that conflation is a distinct defect, so there is one test
/// per direction — a single test asserting "the two agree" would pass for either broken value.
#[cfg(test)]
#[path = "channel_member/settlement_reg_record_tests.rs"]
mod settlement_reg_record_tests;

#[cfg(test)]
#[path = "channel_member/settlement_broadcast_recovery_tests.rs"]
mod settlement_broadcast_recovery_tests;

#[cfg(test)]
#[path = "channel_member/min_confirmations_tests.rs"]
mod min_confirmations_tests;

fn cmd_inspect_l1_deposit(args: &[String]) {
    if args.iter().any(|a| a == "--journal-only") {
        return inspect_l1_deposit_journal_only(args);
    }
    let (normalized, reservation_id) =
        deposit_capacity::split_reservation_option(args).unwrap_or_else(|error| die(error));
    let args = normalized.as_slice();
    const USAGE: &str = "inspect-l1-deposit <tx_hash> <rpc_url> [out.json] [min_confirmations]";
    let tx_hash = args.get(1).unwrap_or_else(|| die(USAGE));
    let rpc = args.get(2).unwrap_or_else(|| die(USAGE));
    let out_path = args
        .get(3)
        .map(String::as_str)
        .unwrap_or("producer_deposit.json");
    let explicit_min_conf = args
        .get(4)
        .map(|value| value.parse::<u64>().unwrap_or_else(|_| die(USAGE)));
    if args.len() > 5 {
        die(USAGE);
    }
    let (_, _, backing) = load_backing();
    let deposit_recipient = Bytes32::from_hex(&backing.deposit_recipient)
        .unwrap_or_else(|e| die(format!("parse deposit_recipient from backing: {e:?}")));
    let deposit_recipient = if let Some(id) = reservation_id.as_deref() {
        deposit_capacity::reserved_recipient(&load_state(), id, tx_hash, deposit_recipient)
            .unwrap_or_else(|error| die(error))
    } else {
        deposit_recipient
    };
    if backing.rollup.is_empty() {
        die("channel_backing.json has no rollup address — cannot verify the deposit on-chain");
    }
    let onchain = fetch_onchain_deposit(
        rpc,
        tx_hash,
        &backing.rollup,
        deposit_recipient,
        explicit_min_conf,
    );
    let request = ProductionDepositRequest {
        deposit_index: onchain.deposit_index,
        depositor: onchain.depositor,
        recipient: deposit_recipient,
        token_index: onchain.token_index,
        amount: U256::from(onchain.amount),
        aux_data: onchain.aux_data,
        expected_deposit_hash_chain: onchain.deposit_hash_chain,
    };
    write_json(out_path, &request);
    println!(
        "{}",
        serde_json::to_string(&request).unwrap_or_else(|e| die(e))
    );
}

/// Co-sign an L1 deposit import (mid-channel deposit): fold a REAL, on-chain-verified deposit into
/// the channel's balance without closing. Usage:
///   channel_member cosign-l1-deposit-import <recipient_slot|auto> <tx_hash> <rpc_url> \
///       [out.json] [min_confirmations] [--allow-unbound-depositor] \
///       [--intmax-block-number=N]
///
/// SECURITY (the fix): `amount`, `depositor` and `token_index` are NO LONGER caller-supplied —
/// they are read from the transaction's `Deposited` log. The ability to lie about them was
/// REMOVED rather than cross-checked. `token_index` still resolves against the channel's active
/// registry, and an UNREGISTERED index is refused fail-closed (TM-7).
///
/// `recipient_slot` may be `auto`, which resolves to the unique active slot whose B-1b bound
/// recipient equals the on-chain depositor.
fn cmd_cosign_l1_deposit_import(args: &[String]) {
    const USAGE: &str = "cosign-l1-deposit-import <recipient_slot|auto> <tx_hash> <rpc_url> \
                         [out.json] [min_confirmations] [--allow-unbound-depositor] \
                         [--intmax-block-number=N]";

    let (normalized, reservation_id) =
        deposit_capacity::split_reservation_option(args).unwrap_or_else(|error| die(error));
    let args = normalized.as_slice();

    // Flags are position-independent; positional args are the non-flag remainder.
    // SECURITY: an UNKNOWN `--flag` is refused rather than ignored. Silently dropping it would let
    // a mistyped or misremembered option (e.g. `--min-confirmations=0`) look accepted while having
    // no effect — the operator would believe they set a policy they did not.
    if let Some(bad) = args.iter().skip(1).find(|a| {
        a.starts_with("--")
            && a.as_str() != "--allow-unbound-depositor"
            && a.as_str() != PROPOSE_EXIT_KIT_FLAG
            && !a.starts_with("--intmax-block-number=")
    }) {
        die(format!("unknown flag {bad:?}\nusage: {USAGE}"));
    }
    let allow_unbound = args.iter().any(|a| a == "--allow-unbound-depositor");
    let intmax_block_number = args
        .iter()
        .filter_map(|arg| arg.strip_prefix("--intmax-block-number="))
        .map(|value| {
            value
                .parse::<u64>()
                .unwrap_or_else(|_| die("--intmax-block-number must be a u63 decimal"))
        })
        .collect::<Vec<_>>();
    if intmax_block_number.len() > 1 {
        die("--intmax-block-number may be specified only once");
    }
    let intmax_block_number = intmax_block_number.first().copied().unwrap_or_default();
    if intmax_block_number == 0 {
        eprintln!(
            "cosign-l1-deposit-import WARNING: no producer-assigned INTMAX block number was \
             supplied; this legacy/unassigned deposit cannot match a live receive_deposit proof"
        );
    }
    let pos: Vec<&String> = args
        .iter()
        .skip(1)
        .filter(|a| !a.starts_with("--"))
        .collect();

    let slot_arg = pos.first().unwrap_or_else(|| die(USAGE));
    let tx_hash = pos.get(1).unwrap_or_else(|| die(USAGE));
    let rpc = pos.get(2).unwrap_or_else(|| die(USAGE));
    let out_path = pos
        .get(3)
        .map(|s| s.as_str())
        .unwrap_or("l1_import_cosigned.json");
    let explicit_min_conf: Option<u64> = pos
        .get(4)
        .map(|s| s.parse().unwrap_or_else(|_| die("bad [min_confirmations]")));

    let mut state = load_state();
    let (_, _, backing) = load_backing();
    let deposit_recipient = Bytes32::from_hex(&backing.deposit_recipient)
        .unwrap_or_else(|e| die(format!("parse deposit_recipient from backing: {e:?}")));
    let deposit_recipient = if let Some(id) = reservation_id.as_deref() {
        deposit_capacity::reserved_recipient(&state, id, tx_hash, deposit_recipient)
            .unwrap_or_else(|error| die(error))
    } else {
        deposit_recipient
    };
    if backing.rollup.is_empty() {
        die("channel_backing.json has no rollup address — cannot verify the deposit on-chain");
    }

    // ── BACKING-DEPOSIT GUARD (adversarial review finding 5; deposit-import-threat-model.md §10)
    // The channel's OWN backing deposits are real `Deposited` logs from this rollup to this
    // `deposit_recipient`, so they pass every check in `fetch_onchain_deposit`. But their value is
    // ALREADY counted — the `setup-backing` deposit by the genesis fund, `withdraw`'s deposits by
    // the withdrawal proof — so importing one credits the channel twice against a single L1
    // escrow and (per §10.5) irreversibly wedges the channel's exit. Refuse them by name.
    //
    // SECURITY (§10.6, the shape of this guard): the check is in TWO parts, and both must run.
    //  1. SET MEMBERSHIP over every hash we know — unconditional. It used to be `if
    //     !deposit_tx.is_empty() && …`, i.e. a guard that DISARMED ITSELF whenever the one recorded
    //     hash was missing, which was every deferred-mode channel and (via §10.4) every channel's
    //     `withdraw` deposit in EVERY mode.
    //  2. APPLICABILITY — a stated conclusion about whether a backing deposit exists at all. An
    //     empty set is only acceptable when the CLI can positively say "none is on-chain yet".
    let known_backing_txs = backing.known_backing_deposit_txs();
    if known_backing_txs.contains(&strip0x(tx_hash)) {
        die(
            "REFUSING: this is the channel's BACKING deposit (channel_backing.json \
             backing_deposit_txs/deposit_tx). Its value is already counted against the channel's \
             L1 escrow — importing it would credit the channel twice against one escrow.",
        );
    }
    match backing.resolved_backing_deposit_status() {
        // The set is authoritative and non-empty: the guard above really compared something.
        BackingDepositStatus::Landed if !known_backing_txs.is_empty() => {}
        // "Landed" with nothing to compare against is a self-contradictory record: a backing
        // deposit exists on-chain but we cannot name it, so we cannot tell this import apart from
        // it. FAIL CLOSED rather than let the guard evaluate to a vacuous truth.
        BackingDepositStatus::Landed => die(
            "REFUSING: channel_backing.json says the backing deposit has LANDED but records no \
             transaction hash for it — the backing-deposit guard cannot tell this import apart \
             from the channel's own deposit. Re-run `setup-backing`, or add the hash to \
             `backing_deposit_txs`. Fail-closed.",
        ),
        // NOT APPLICABLE, and we say so. `setup-backing` deferred the deposit to `withdraw`, so
        // no backing deposit is on-chain yet and no import can be one. This is a genuine, safe
        // flow (mid-channel imports before `withdraw` runs — `tests/itx_faucet_cli_e2e.rs`), and
        // blanket-failing-closed on an empty set would refuse it. The note exists so that "the
        // guard did not run" is never indistinguishable from "the guard ran and passed".
        BackingDepositStatus::Deferred => eprintln!(
            "cosign-l1-deposit-import SECURITY NOTE: the backing-deposit guard is NOT APPLICABLE \
             here — channel_backing.json records backing_deposit_status=deferred, i.e. \
             `setup-backing` deferred the on-chain deposit to `withdraw` and no backing deposit \
             exists on-chain yet, so this import cannot be one. The guard re-arms automatically \
             once `withdraw` makes (and records) the deposit."
        ),
        // Pre-dates the field and carries no evidence either way. FAIL CLOSED: this is the state
        // in which the old code silently skipped the guard.
        BackingDepositStatus::Unknown => die(
            "REFUSING: channel_backing.json does not record whether the channel's own backing \
             deposit is on-chain (backing_deposit_status is absent/unknown and no deposit_tx is \
             recorded). The backing-deposit guard cannot be evaluated, and a silent skip is what \
             this refusal exists to prevent (deposit-import-threat-model.md §10). Re-run \
             `setup-backing` to re-arm the guard. Fail-closed.",
        ),
    }

    let onchain = fetch_onchain_deposit(
        rpc,
        tx_hash,
        &backing.rollup,
        deposit_recipient,
        explicit_min_conf,
    );

    // ── REPLAY LEDGER (threat model §4) ────────────────────────────────────────────────────
    // The channel layer has NO nullifier SET — `shared_native_nullifier_root` is a keccak CHAIN,
    // and re-folding an identical nullifier always yields a different root, so the native gate's
    // `ensure_different_root` passes on a replay BY CONSTRUCTION. This ledger is therefore the
    // only thing standing between a repeated import and a double credit. Keyed on the canonical
    // L1 deposit identity (chain-scoped contract + the contract's own monotone `depositCount`),
    // NOT on the tx hash: one transaction can carry several `Deposited` logs.
    // SECURITY (adversarial review finding 6): CANONICALIZE the rollup before keying. `hex_body`
    // accepts both `0xabc…` and `abc…`, and `setup-backing` writes `rollup` verbatim from argv —
    // so keying on the raw field would give the SAME deposit two different ledger keys under two
    // spellings, and a replay would slip through. Strip `0x` and lowercase.
    let deposit_identity = format!(
        "{}:{}:{}",
        onchain.chain_id,
        strip0x(&backing.rollup),
        onchain.deposit_index
    );
    let already_imported = state.imported_deposits.contains(&deposit_identity);

    // ── CREDIT BINDING (threat model §5) ───────────────────────────────────────────────────
    let balance_state = &state.snapshot.state.balance_state;
    let active = balance_state.member_count as usize + balance_state.delegate_count as usize;
    // UNCONDITIONAL: if the depositor is a channel participant's bound exit address, the deposit
    // belongs to THAT slot. No flag may redirect it — this is the leg that blocks "Mallory imports
    // Alice's genuine deposit into Mallory's slot".
    //
    // SECURITY (ambiguity, adversarial review finding 1): `join_delegate` does not enforce that
    // B-1b recipients are DISTINCT, so a joining member can declare someone else's L1 address as
    // its own bound recipient. A first-match lookup would then resolve the victim's deposit to the
    // ATTACKER's slot (and `auto` is exactly what the chain-driven co-signer path uses). So we
    // collect ALL matches and refuse on more than one — a duplicated exit address is itself the
    // attack signature, and there is no safe way to pick. `cmd_init` also rejects the duplicate at
    // join time; this is the defense-in-depth half for states created before that check existed.
    let depositor_slots: Vec<usize> = (0..active)
        .filter(|&i| balance_state.recipients[i] == onchain.depositor)
        .collect();
    if depositor_slots.len() > 1 {
        die(format!(
            "AMBIGUOUS BINDING REFUSED: the on-chain depositor {} is the bound (B-1b) recipient of \
             {} ACTIVE slots {:?}. A duplicated exit address makes the credited slot ambiguous \
             (and is how a joining member would try to capture someone else's deposit) — refusing.",
            onchain.depositor.to_hex(),
            depositor_slots.len(),
            depositor_slots
        ));
    }
    let depositor_slot = depositor_slots.first().copied();

    let recipient_slot: usize = if slot_arg.as_str() == "auto" {
        depositor_slot.unwrap_or_else(|| {
            die(format!(
                "`auto` could not resolve a slot: no ACTIVE slot's bound recipient equals the \
                 on-chain depositor {} — pass an explicit slot",
                onchain.depositor.to_hex()
            ))
        })
    } else {
        slot_arg.parse().unwrap_or_else(|_| die(USAGE))
    };
    if recipient_slot >= active {
        die(format!(
            "recipient_slot {recipient_slot} is not an ACTIVE slot (active = {active})"
        ));
    }
    match depositor_slot {
        Some(j) if j != recipient_slot => die(format!(
            "CREDIT MISDIRECTION REFUSED: the on-chain depositor {} is the bound (B-1b) recipient \
             of ACTIVE slot {j}, but this import would credit slot {recipient_slot}. This refusal \
             is unconditional — --allow-unbound-depositor does NOT override it.",
            onchain.depositor.to_hex()
        )),
        Some(_) => {}
        None => {
            // The depositor is bound to NO slot (a third party / the operator funding a slot whose
            // recipient is a synthetic address, e.g. the $ITX faucet). Allowed only when the caller
            // says so explicitly.
            //
            // WHO PASSES IT (keep in sync with doc/tasks/deposit-import-threat-model.md): the
            // server-key api routes do — `api/routes/deposit.js` (both import paths) and
            // `api/routes/channel-init.js` — because there the DEPOSITOR IS THE SERVER, not the
            // member, so its address is bound to no slot by construction. The browser relays do
            // NOT pass it: a MetaMask deposit comes from the member's own bound address.
            //
            // This flag can only widen the `None` arm above. It is NOT consulted on the
            // misdirection arm (`Some(j) if j != recipient_slot`), which dies unconditionally, so
            // it can never redirect a deposit that belongs to someone.
            if !allow_unbound {
                die(format!(
                    "REFUSING: the on-chain depositor {} is not the bound (B-1b) recipient of \
                     ACTIVE slot {recipient_slot} (which is {}), and is not bound to any slot. \
                     Pass --allow-unbound-depositor to credit a third-party/operator deposit.",
                    onchain.depositor.to_hex(),
                    balance_state.recipients[recipient_slot].to_hex()
                ));
            }
            eprintln!(
                "cosign-l1-deposit-import: WARNING — crediting slot {recipient_slot} from \
                 depositor {} which is bound to NO active slot (--allow-unbound-depositor).",
                onchain.depositor.to_hex()
            );
        }
    }

    // Keep the reservation active throughout proving/signing (which may itself save receipts).
    // Exclude it ONLY from this exact deposit's capacity calculation; release it with the WAL
    // commit after N-of-N succeeds. A pre-sign receipt save cannot release reserved room early.
    if let Some(id) = reservation_id.as_ref() {
        let reservation = state
            .deposit_capacity_reservations
            .get(id)
            .unwrap_or_else(|| {
                die("deposit capacity reservation not found; do not send another deposit")
            });
        let expected_hash = Bytes32::from_hex(tx_hash).unwrap_or_else(|e| die(e));
        if reservation.completed != already_imported
            || reservation.tx_hash != Some(expected_hash)
            || reservation.token_index != onchain.token_index
            || reservation.amount != onchain.amount
            || !reservation
                .recipient_slots
                .contains(&(recipient_slot as u32))
        {
            die("on-chain deposit differs from its reserved transaction/token/amount/recipient");
        }
    }
    if already_imported {
        if let Some(result) = deposit_recovery::completed(tx_hash) {
            write_json(out_path, &result);
            println!(
                "L1 deposit already imported; recovered the same durable receipt without signing again."
            );
            return;
        }
        die(format!(
            "REPLAY REFUSED: L1 deposit {deposit_identity} was already imported, but no durable result receipt is available; restore that receipt instead of re-crediting"
        ));
    }
    let amount = onchain.amount;
    let token_index = onchain.token_index;
    let deposit = Deposit {
        // REAL on-chain deposit index (the contract's monotone `depositCount`): this is what makes
        // `Deposit::nullifier()` unique per real deposit. See the threat model §4 Finding A.
        deposit_index: U63::new(onchain.deposit_index)
            .unwrap_or_else(|e| die(format!("deposit_index out of range: {e:?}"))),
        // The keyless producer's deposit-only INTMAX block, never the L1 receipt block. The API
        // obtains this from the producer's durable receipt before asking members to cosign.
        block_number: intmax3_zkp::common::u63::BlockNumber::new(intmax_block_number)
            .unwrap_or_else(|e| die(format!("--intmax-block-number out of range: {e:?}"))),
        depositor: onchain.depositor,
        recipient: deposit_recipient,
        token_index,
        amount: U256::from(amount),
        aux_data: onchain.aux_data,
    };

    let snapshot = &state.snapshot;
    let bp_keys = keys_for(state.controlled[0].keygen_seed);

    let recipient_regev_pk = &snapshot.members[recipient_slot].regev_pk;
    // SECURITY: this seed is deliberately FIXED per channel, and that is safe here — unlike
    // `cmd_send`, this randomness protects nothing. It encrypts `amount`, which is a PUBLIC L1
    // deposit value (it is an argument of the `deposit()` transaction, in the deposit hash chain,
    // and in the channel's `channel_fund` in the clear). Reuse across imports can therefore leak
    // only the difference of two already-public numbers. Determinism is load-bearing instead: the
    // TM-7 co-signer gate REBUILDS this exact `recipient_delta` from its own RNG and requires
    // digest equality with the proposal (rebuild-equality), which is what refuses a divergent
    // bundle. Do not "fix" this to fresh randomness without also reworking that gate.
    let mut rng = StdRng::seed_from_u64(0xDE_0517 ^ channel_id_env() as u64);
    let (recipient_delta, _) = encrypt_amount(&mut rng, recipient_regev_pk, amount)
        .unwrap_or_else(|e| die(format!("encrypt deposit amount: {e:?}")));

    let built = build_l1_deposit_import(
        &bp_keys,
        snapshot,
        &deposit,
        recipient_slot,
        &recipient_delta,
        LEVEL,
    )
    .unwrap_or_else(|e| die(format!("build_l1_deposit_import: {e}")));

    // The ONE signed head. The fund-import leg (`built.fund_import_leg`) is an unsigned
    // verification step and is never proposed, signed, synced or acknowledged as a head
    // (2026-10-15 review: a signed fund-import head shares this head's close backing key and
    // strands the deposit).
    let mut import_state = built.import_state.clone();

    // TM-7 (two-leg gate): derives and verifies the fund-import leg AND rebuilds the canonical
    // import head (rebuild-equality) from this co-signer's OWN deterministic `recipient_delta`,
    // so a divergent proposal (wrong credit position / doctored amount / a head chained onto the
    // leg) is refused even though this CLI also happens to be the builder.
    verify_l1_deposit_import_transition(
        &state.snapshot.state,
        &state.snapshot.settled_tx_accumulator,
        &state.snapshot.record,
        &deposit,
        &import_state,
        recipient_slot,
        &recipient_delta,
    )
    .unwrap_or_else(|e| die(format!("L1 deposit import transition invalid: {e}")));

    let deposit_predecessor = state.snapshot.state.clone();
    admit_credit_safe_successor_excluding(
        &mut state,
        &deposit_predecessor,
        &import_state,
        reservation_id.as_deref(),
    )
    .unwrap_or_else(|error| die(error));

    if propose_exit_kit_requested(args) {
        emit_exit_kit_proposal(serde_json::json!({
            "kind": "l1DepositImport",
            "record": state.snapshot.record,
            "members": state.snapshot.members,
            "importState": import_state,
        }));
    }

    ledger_sign_all_controlled(
        &mut state,
        &mut import_state,
        StateSigningPurpose::L1DepositImport,
        None,
    );
    verify_all_signatures(
        &state.snapshot.record,
        &state.snapshot.members,
        &import_state,
    )
    .unwrap_or_else(|e| die(format!("L1 deposit import head not N-of-N signed: {e}")));

    adopt_head_with_exit_kit_receipts(&mut state, import_state.clone());
    state.snapshot.settled_tx_accumulator = built.settled_tx_accumulator;
    // Consume the deposit in the SAME save as the new snapshot: the credit and the ledger entry
    // land together, so a crash cannot leave a credited-but-unconsumed deposit.
    state.imported_deposits.insert(deposit_identity.clone());
    if let Some(id) = reservation_id.as_ref() {
        state
            .deposit_capacity_reservations
            .get_mut(id)
            .expect("verified reservation")
            .completed = true;
    }

    let result = serde_json::json!({
        "importState": import_state,
        "txHash": tx_hash,
        "depositIndex": onchain.deposit_index,
        "intmaxBlockNumber": intmax_block_number,
    });
    deposit_recovery::commit(
        deposit_predecessor.digest,
        &state,
        &result,
        tx_hash,
        out_path,
    );
    println!(
        "cosign-l1-deposit-import OK: slot {} received {} deposit import (base token_index {}, \
         L1 deposit {}). New state_version = {}.",
        recipient_slot,
        amount,
        token_index,
        deposit_identity,
        import_state.balance_state.state_version
    );
}

#[cfg(test)]
#[path = "channel_member/tx_gas_limit_cap_tests.rs"]
mod tx_gas_limit_cap_tests;

// Publishes the resident producer's validity candidate: one blob post per producer block (each
// with that block's own pending-chain checkpoint), then proof-DA attestation and finalization.
// Off the devnet every post is `postBlockAndSubmitWithHeads`, bound to the rollup head it extends
// and carrying the head digest of every signed sub-block (Immunefi #104962; on the devnet too for
// a sub-block that names a signer), and every round waits for the RPC's finalized head before
// the next is signed.
fn cmd_publish_wallet_validity(args: &[String]) {
    use intmax3_zkp::validity_prover_service::{ValidityFinalizeArtifact, ValidityPostingArtifact};
    let rpc = args
        .get(1)
        .unwrap_or_else(|| die("publish-wallet-validity <rpc> <posting.json> <finalize.json>"));
    let chain_id = rpc_chain_id(rpc);
    let guarded = chain_id != DEVNET_CHAIN_ID;
    let posting: ValidityPostingArtifact =
        read_json(args.get(2).unwrap_or_else(|| die("posting file required")));
    let final_artifact: ValidityFinalizeArtifact =
        read_json(args.get(3).unwrap_or_else(|| die("finalize file required")));
    let (_, _, backing) = load_backing();
    let rollup = backing.rollup;
    let r = &posting.receipt;
    let v: serde_json::Value =
        serde_json::from_str(&final_artifact.vpis_json).unwrap_or_else(|e| die(e));
    if r.final_block_number <= r.initial_block_number
        || r.final_block_number - r.initial_block_number != posting.sub_blocks.len() as u64
        || r.final_extended_state_commitment != final_artifact.final_state_root
        || v["initial_block_number"].as_u64() != Some(r.initial_block_number)
        || v["final_block_number"].as_u64() != Some(r.final_block_number)
        || v["initial_ext_commitment"].as_str()
            != Some(r.initial_extended_state_commitment.to_hex().as_str())
        || v["final_ext_commitment"].as_str()
            != Some(r.final_extended_state_commitment.to_hex().as_str())
    {
        die("wallet validity artifact receipt/public inputs mismatch");
    }
    let contracts = require_contracts_dir(
        "publish-wallet-validity",
        &["script/WalletL1Lifecycle.s.sol"],
    );
    let config_path = std::env::var("WALLET_VALIDITY_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| contracts.join("test/data/mle_fixture_config.json"));
    let config = fs::read_to_string(config_path).unwrap_or_else(|e| die(e));
    let payload = intmax3_zkp::utils::mle_prover::validate_mle_v2_full_against_config_json(
        &final_artifact.validity_mle_json,
        &config,
    )
    .unwrap_or_else(|e| die(format!("validity compact proof: {e}")));
    let hash = format!("0x{}", hex::encode(keccak_hash::keccak(&payload).0));
    let length = u32::try_from(payload.len()).unwrap_or_else(|_| die("proof too large"));
    let dir = contracts
        .parent()
        .unwrap()
        .join(PROOF_DA_DIR)
        .join(format!("wallet-validity-{}", r.candidate_id.to_hex()));
    fs::create_dir_all(&dir).unwrap_or_else(|e| die(e));
    // The immutable producer candidate identifies one exact posting sequence across retries.
    let manifest = serde_json::json!({"rollup":rollup,"posting":posting,"finalize":final_artifact});
    let manifest_path = dir.join("candidate.json");
    if manifest_path.exists() {
        let previous: serde_json::Value = read_json(manifest_path.to_str().unwrap());
        if previous != manifest {
            die("wallet validity candidate changed on retry");
        }
    } else {
        write_private_json_at(&manifest_path, &manifest);
    }
    let payload_path = dir.join("proof.bin");
    write_private_bytes_at(&payload_path, &payload);
    let vpis_path = dir.join("vpis.json");
    let mle_path = dir.join("validity.json");
    write_private_bytes_at(&vpis_path, final_artifact.vpis_json.as_bytes());
    write_private_bytes_at(&mle_path, final_artifact.validity_mle_json.as_bytes());
    let signer = LazyL1Signer::new(rpc);
    let sender = signer.get().address();
    if !same_hex_value(&sender, v["prover"].as_str().unwrap_or_default()) {
        die("validity prover is not the configured L1 signer");
    }
    let journal_path = dir.join("posts.json");
    let mut journal = load_or_create_proof_da_post_journal(
        &journal_path,
        chain_id,
        &rollup,
        &sender,
        &hash,
        length,
        &final_artifact.final_state_root.to_hex(),
        posting.sub_blocks.len(),
    );
    let blocks: Vec<serde_json::Value> = posting.sub_blocks.iter().map(|b| {
        let pin = keccak_hash::keccak([b.deposit_hash_chain.to_bytes_be(), b.channel_reg_hash_chain.to_bytes_be()].concat());
        serde_json::json!({"channel_id":b.channel_id,"timestamp":b.timestamp,"tx_tree_root":b.tx_tree_root,"key_ids":b.key_ids,"head_digest":b.head_digest.to_hex(),"pending_chains_pin":format!("0x{}",hex::encode(pin.0))})
    }).collect();
    let lc =
        serde_json::json!({"blocks":blocks,"final_state_root":final_artifact.final_state_root});
    let current = cast_call(rpc, &rollup, "blockNumber()(uint64)", &[]);
    let expected = r.initial_block_number + journal.rounds.len() as u64;
    // The final journal round may have been signed but not mined at a crash.
    let height = parse_u64_quantity(
        current.split_whitespace().next().unwrap_or_default(),
        "rollup block number",
    );
    if height != expected && !(journal.rounds.len() > 0 && height + 1 == expected) {
        die("rollup head differs from saved validity posting progress");
    }
    let mut last = None;
    for i in 0..posting.sub_blocks.len() {
        last = Some(post_block_round(
            &rollup,
            &lc,
            i,
            signer.get(),
            rpc,
            payload_path.to_str().unwrap(),
            &payload,
            &hash,
            length,
            &journal_path,
            &mut journal,
            guarded,
        ));
    }
    let (sub_id, sidecars) = last.unwrap();
    // NOT --skip-simulation: `finalize` catches a failed verification (out of gas included) and
    // returns after emitting FinalizeRejected, so the cheapest gas at which it does not revert is
    // the rejecting one, and eth_estimateGas finds that (rehearsal: 6.6M limit,
    // FinalizeRejected(MleVerificationFailed); the accepted finalize used 16.8M). The simulated gas
    // of the accepted run is the right base, and forge gives each transaction that gas times
    // --gas-estimate-multiplier as its limit.
    let run_finalize_script = |broadcast: bool, multiplier: u64| {
        let multiplier = multiplier.to_string();
        let mut forge = Command::new("forge");
        forge
            .current_dir(&contracts)
            .args([
                "script",
                "script/WalletL1Lifecycle.s.sol",
                "--sig",
                "finalizeValidity()",
                "--rpc-url",
                rpc,
                "--slow",
                "--gas-estimate-multiplier",
                &multiplier,
            ])
            .env("ROLLUP", &rollup)
            .env("SUB_ID", &sub_id)
            .env("BLOB_SIDECARS", &sidecars)
            .env("WALLET_VPIS_PATH", &vpis_path)
            .env("WALLET_VALIDITY_PATH", &mle_path);
        if broadcast {
            forge.arg("--broadcast");
        }
        signer.get().append_to_command(&mut forge);
        let output = forge.output().unwrap_or_else(|e| die(e));
        if !output.status.success() {
            die(format!(
                "wallet validity finalize: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    };
    // Twice the simulation, not 1.3x: the simulation prices by foundry.toml's evm_version, and
    // Sepolia's fork of 2026-10-06 charges ~111k (was 22.1k) per new storage slot. But an EIP-7825
    // chain refuses any transaction whose LIMIT exceeds 2^24 before running it, and attestProofData
    // alone simulates at ~15.4M. So simulate first (forge records each transaction's simulated gas
    // under dry-run/), then lower the multiplier until the largest transaction fits under the cap.
    run_finalize_script(false, 100);
    let dry_run = contracts.join(format!(
        "broadcast/WalletL1Lifecycle.s.sol/{chain_id}/dry-run/finalizeValidity-latest.json"
    ));
    let simulated = max_simulated_gas(&read_json::<serde_json::Value>(dry_run.to_str().unwrap()));
    let cap = l1_tx_gas_limit_cap();
    let multiplier = capped_gas_multiplier(simulated, 200, cap).unwrap_or_else(|| {
        die(format!(
            "wallet validity finalize: a transaction simulates at {simulated} gas, above the \
             {cap:?} per-transaction gas limit cap (EIP-7825; L1_TX_GAS_LIMIT_CAP=0 lifts it on a \
             chain that does not enforce one)"
        ))
    });
    eprintln!(
        "[validity] largest simulated transaction {simulated} gas; gas limits at {multiplier}% of \
         the simulation (cap {cap:?})"
    );
    run_finalize_script(true, multiplier);
    // The candidate is finalized at or after its last post. Public RPCs cap eth_getLogs ranges,
    // so scan forward from that receipt in bounded windows instead of from genesis.
    let topic = format!(
        "0x{}",
        hex::encode(keccak_hash::keccak(b"Finalized(uint256,bytes32)").0)
    );
    let mut from = journal
        .rounds
        .last()
        .and_then(|round| round.receipt_block_number)
        .unwrap_or_else(|| die("validity posts have no recorded receipt block"));
    let head = parse_u64_quantity(cast(&["block-number", "--rpc-url", rpc]).trim(), "L1 head");
    let window = std::env::var("L1_LOG_WINDOW_BLOCKS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(1000);
    let mut found = None;
    while found.is_none() && from <= head {
        let to = head.min(from + window - 1);
        let filter = serde_json::json!({"address":rollup,"fromBlock":format!("0x{from:x}"),
            "toBlock":format!("0x{to:x}"),"topics":[topic]});
        let logs: serde_json::Value = serde_json::from_str(&cast(&[
            "rpc",
            "eth_getLogs",
            &filter.to_string(),
            "--rpc-url",
            rpc,
        ]))
        .unwrap_or_else(|e| die(e));
        found = logs
            .as_array()
            .unwrap_or_else(|| die("invalid Finalized logs"))
            .iter()
            .find(|l| {
                l["removed"].as_bool() != Some(true)
                    && l["data"]
                        .as_str()
                        .map(|d| same_hex_value(d, &final_artifact.final_state_root.to_hex()))
                        .unwrap_or(false)
            })
            .cloned();
        from = to + 1;
    }
    let found = found.unwrap_or_else(|| die("no canonical Finalized event for validity candidate"));
    write_json(
        "wallet_validity_receipt.json",
        &serde_json::json!({"candidateId":r.candidate_id,"transactionHash":found["transactionHash"]}),
    );
}

/// Pay a settled burn on L1 with its withdrawal proof alone, then pull the credit.
///
/// A partial withdrawal is an inter-channel send to the reserved BURN channel with an L1 recipient.
/// The members' consent is the validity of the N-of-N signed channel update that carried it, so L1
/// pays it from the base withdrawal proof (`IntmaxRollup.withdrawNative`/`withdrawERC20`) exactly
/// as a receive proof consumes an inter-channel transfer: no settlement manager, no separate L1
/// authorization and no channel freeze (the channel may keep advancing after the burn).
///
/// Usage:
///   channel_member pw-finalize <rpc_url>
///
/// Reads, from the working directory (staged by the relay):
///   channel_backing.json  `rollup` — the backing IntmaxRollup that verifies and pays the proof
///                         (no settlement manager is involved; `settlement.json` is not read)
///   burn_cosigned.json  the N-of-N signed burn head (`ChannelState`)
///   pw_producer.json    `blockReceipt` (the burn's producer receipt), `liveReceipt.baseNonce`
///   pw_artifacts.json   the daemon's `liveBurnPayoutArtifacts` response
/// Writes:
///   pw_payout_store.bin (+ `.lock`)  the crash-safe payout journal
///   <contracts>/../proof-da-output/pw-payout-<candidateId>/{payout,withdrawal_mle}.json  the
///     exact `RunPartialWithdrawalPayout.s.sol` inputs
///
/// On success it prints exactly one JSON line on stdout (see [`print_pw_finalize_result`]); every
/// progress line goes to stderr. Every refusal exits non-zero with its reason on stderr. A proof
/// anchored at a root L1 has not finalized yet is refused, before any payout transaction is
/// journaled or sent, with a message containing both [`PW_ANCHOR_NOT_FINALIZED`] and
/// `retry after the finalized head advances` (the same finality-wait phrase as an unfinalized
/// receipt); publish the validity candidate ending at that anchor and run the command again.
fn cmd_pw_finalize(args: &[String]) {
    let rpc = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| die("pw-finalize needs <rpc_url>"));
    // The burner's own recovery path (2026-11-09): a payout receipt downloaded from the relay
    // (`GET .../partial-withdrawal/payout-receipt`: pw_artifacts.json, pw_producer.json,
    // burn_cosigned.json) is complete once the proof's anchor is finalized, so anyone holding
    // those three files, an RPC and an L1 key can pay the burn without the relay. Such a
    // directory has no channel_backing.json; the rollup then comes from `ROLLUP`.
    let rollup = if Path::new(BACKING_FILE).exists() {
        let backing: ChannelBacking = read_private_json(BACKING_FILE);
        if backing.rollup.trim().is_empty() {
            die(format!(
                "{BACKING_FILE} names no rollup; the burn cannot be paid without it"
            ));
        }
        backing.rollup.trim().to_string()
    } else {
        std::env::var("ROLLUP")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| {
                die(format!(
                    "pw-finalize: no {BACKING_FILE} here; set ROLLUP=<rollup address> when paying a \
                     burn from a downloaded payout receipt"
                ))
            })
    };
    let l1_signer = LazyL1Signer::new(&rpc);
    run_partial_withdrawal_payout(&rpc, &l1_signer, &rollup);
}

#[cfg(test)]
#[path = "channel_member/partial_withdrawal_reconcile_tests.rs"]
mod partial_withdrawal_reconcile_tests;

#[cfg(test)]
#[path = "channel_member/daemon_signer_rule_tests.rs"]
mod daemon_signer_rule_tests;

#[cfg(test)]
#[path = "channel_member/signing_ledger_tests.rs"]
mod signing_ledger_tests;

#[cfg(test)]
#[path = "channel_member/falcon_identity_tests.rs"]
mod falcon_identity_tests;

/// THE chain-id selection rule for `deploy-settlement`, pinned.
///
/// WHAT THESE TESTS ARE FOR: both manifests now use real circuit-specific pinned-v2 verification.
/// The wallet-demo manifest nevertheless remains anvil-only because its challenge/workflow policy
/// is not a release manifest. These tests pin both properties: no public chain can select it, and a
/// future edit cannot silently put an always-true verifier back into the devnet path.
#[cfg(test)]
#[path = "channel_member/deploy_plan_tests.rs"]
mod deploy_plan_tests;

#[cfg(test)]
#[path = "channel_member/cosigner_recipient_setup_tests.rs"]
mod cosigner_recipient_setup_tests;

#[cfg(test)]
#[path = "channel_member/hunt3_signer_tests.rs"]
mod hunt3_signer_tests;
