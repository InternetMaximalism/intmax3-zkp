//! Paying out a partial withdrawal on L1.

use super::*;

/// Stable stderr marker of the one refusal the relay is expected to resolve and retry: the proof's
/// anchor root is not (yet) an L1-finalized state root of the rollup.
pub(crate) const PW_ANCHOR_NOT_FINALIZED: &str = "payout anchor is not L1-finalized";

/// The proof-committed withdrawal leaf must be the leaf of the burn the signed head carries.
///
/// The live prover already binds its proof to the journaled burn transition. This re-checks, from
/// the staged files alone, that the artefacts belong to THIS signed burn and not to another proof
/// a relay staged by mistake: the head's digest is its own IMCH signing digest, it is the burn's
/// channel, and the leaf's `(recipient, token, amount, auxData)` rebuilt into the burn's 1-tx
/// `TxV2` tree at the burn's base nonce reproduces the co-signed `h2_tag` (the root the N-of-N
/// signed and the single-withdrawal circuit verifies the transfer against).
pub(crate) fn require_payout_leaf_is_the_signed_burn(
    cosigned_head: &serde_json::Value,
    channel_id: ChannelId,
    burn_base_nonce: u32,
    withdrawal: &Withdrawal,
) -> Bytes32 {
    let head: ChannelState = serde_json::from_value(cosigned_head.clone())
        .unwrap_or_else(|e| die(format!("burn_cosigned.json is not a channel state: {e}")));
    if head.digest != head.signing_digest() || head.channel_id != channel_id {
        die("burn_cosigned.json digest/channel does not match its own signed content");
    }
    // A burn debits a u64 channel amount; the leaf's U256 must be exactly that value.
    let limbs = withdrawal.amount.to_u32_vec();
    if limbs[..6].iter().any(|limb| *limb != 0) {
        die("proof-committed burn amount exceeds u64");
    }
    let amount = (u64::from(limbs[6]) << 32) | u64::from(limbs[7]);
    let transfer = inter_channel_base_transfer(
        intmax3_zkp::circuits::balance::common::recipient::calculate_recipient_from_address(
            withdrawal.recipient,
        ),
        withdrawal.token_index,
        amount,
        withdrawal.aux_data,
    );
    let (_, tree) = inter_channel_tx_v2(channel_id, &transfer, burn_base_nonce);
    let rebuilt: Bytes32 = tree.get_root().into();
    if rebuilt != head.h2_tag {
        die(format!(
            "pw_artifacts.json does not pay the signed burn: its leaf rebuilds H2 {} but \
             burn_cosigned.json carries h2_tag {}",
            rebuilt.to_hex(),
            head.h2_tag.to_hex()
        ));
    }
    head.digest
}

/// The single stdout line of a successful `pw-finalize` run.
pub(crate) fn print_pw_finalize_result(
    candidate: &intmax3_zkp::partial_withdrawal_payout::PartialWithdrawalCandidate,
) {
    let w = &candidate.artifacts.withdrawal;
    let result = serde_json::json!({
        "complete": candidate.is_complete(),
        "candidateId": candidate.candidate_id,
        "channelId": candidate.channel_id.as_u64(),
        "rollup": candidate.rollup,
        "recipient": w.recipient,
        "tokenIndex": w.token_index,
        "amount": w.amount.to_string(),
        "nullifier": w.nullifier,
        "auxData": w.aux_data,
        "anchorStateRoot": candidate.artifacts.producer_anchor.extended_state_commitment,
        "anchorBlockNumber": candidate.artifacts.producer_anchor.block_number,
        "payoutTxHash": candidate.payout_confirmation.as_ref().map(|c| c.receipt.tx_hash),
        "pullTxHash": candidate.pull_confirmation.as_ref().map(|c| c.receipt.tx_hash),
        "recipientPullDelegated": candidate.recipient_pull_delegated,
    });
    println!("{result}");
}

/// Crash-safe L1 payout driver for a proved partial withdrawal, per the protocol documented on
/// `RunPartialWithdrawalPayout.s.sol`: dry-run the script for the EXACT calldata, persist a
/// `BroadcastIntent` (caller, nonce, calldata hash, pre-payout credit) in the durable payout
/// store, only then send at that pinned nonce, then confirm with the receipt + the on-chain
/// observations the store demands (finalized anchor, used nullifier) and the exact credit delta.
/// Every step is idempotent: a crashed run re-enters at the recorded phase and reconciles a mined
/// transaction by stored hash or pinned sender/nonce.
pub(crate) fn run_partial_withdrawal_payout(rpc: &str, l1_signer: &LazyL1Signer, rollup: &str) {
    use intmax3_zkp::partial_withdrawal_payout::{
        BroadcastIntent, L1CallKind, PartialWithdrawalPayoutStore, PartialWithdrawalProofArtifacts,
        PartialWithdrawalResumeAction, PayoutConfirmation, PreparePartialWithdrawalPayout,
        PullConfirmation, partial_withdrawal_resume_action,
    };

    let contracts_dir =
        require_contracts_dir("pw-finalize", &["script/RunPartialWithdrawalPayout.s.sol"]);
    let contracts_dir = contracts_dir.to_string_lossy().to_string();

    // Staged by the API route from the daemon's `liveBurnPayoutArtifacts` response.
    let artifacts: PartialWithdrawalProofArtifacts = read_json("pw_artifacts.json");
    let producer_meta: serde_json::Value = read_json("pw_producer.json");
    let cosigned_head: serde_json::Value = read_json("burn_cosigned.json");

    let chain_id = rpc_chain_id(rpc);
    let rollup_addr = rollup
        .parse::<Address>()
        .unwrap_or_else(|e| die(format!("parse rollup address: {e}")));
    let producer_receipt: intmax3_zkp::block_producer_service::BlockProducerReceipt =
        serde_json::from_value(producer_meta["blockReceipt"].clone())
            .unwrap_or_else(|e| die(format!("pw_producer.json blockReceipt: {e}")));
    let burn_base_nonce = producer_meta["liveReceipt"]["baseNonce"]
        .as_u64()
        .unwrap_or_else(|| {
            die(
                "pw_producer.json liveReceipt.baseNonce missing (was the burn settled in the \
                 live authority?)",
            )
        })
        .checked_sub(1)
        .unwrap_or_else(|| die("live baseNonce 0 cannot follow a burn"));
    let burn_base_nonce =
        u32::try_from(burn_base_nonce).unwrap_or_else(|_| die("burn base nonce exceeds u32"));
    let channel_id_u64 = cosigned_head["channelId"]
        .as_u64()
        .unwrap_or_else(|| die("burn_cosigned.json missing channelId"));
    let channel_id =
        ChannelId::new(channel_id_u64).unwrap_or_else(|e| die(format!("channel id: {e:?}")));
    let signed_head_digest = require_payout_leaf_is_the_signed_burn(
        &cosigned_head,
        channel_id,
        burn_base_nonce,
        &artifacts.withdrawal,
    );

    let mut store = PartialWithdrawalPayoutStore::open("pw_payout_store.bin")
        .unwrap_or_else(|e| die(format!("open payout store: {e}")));
    let candidate = store
        .prepare(PreparePartialWithdrawalPayout {
            chain_id,
            rollup: rollup_addr,
            channel_id,
            signed_head_digest,
            burn_base_nonce,
            producer_receipt,
            artifacts: artifacts.clone(),
        })
        .unwrap_or_else(|e| die(format!("payout store prepare: {e}")));
    let candidate_id = candidate.candidate_id;
    eprintln!(
        "pw-finalize: payout candidate {candidate_id} prepared (lane {:?})",
        candidate.lane
    );

    // A serialized confirmation is not self-authenticating: its receipt or the finalized head
    // that covered it may have been replaced while this process was down.  Revalidate before any
    // stored `ContinueAfterPayout`/`Done` state is allowed to influence the next fund action.
    revalidate_candidate_l1_confirmations(rpc, &candidate);
    let authority = read_durable_l1_checkpoint(rpc, chain_id);

    let nullifier_hex = candidate.artifacts.withdrawal.nullifier.to_string();
    let anchor_root_hex = candidate
        .artifacts
        .producer_anchor
        .extended_state_commitment
        .to_string();
    let chain_state =
        read_partial_withdrawal_onchain_state(rpc, rollup, &nullifier_hex, authority.block_number);
    require_stable_durable_l1_checkpoint(rpc, &authority);
    let resume_action = partial_withdrawal_resume_action(&candidate, chain_state)
        .unwrap_or_else(|e| die(format!("unsafe partial-withdrawal resume state: {e}")));

    let recipient = candidate.artifacts.withdrawal.recipient;
    let recipient_hex = recipient.to_string();
    let is_native = candidate.artifacts.withdrawal.token_index == 0;
    let step = if is_native {
        "withdrawNativeStep()"
    } else {
        "withdrawErc20Step()"
    };

    // Stage the exact script inputs under a per-candidate directory foundry may read
    // (`../proof-da-output/`). A shared filename would let two channels' concurrent runs swap
    // proofs between the dry-run that fixes the calldata and the intent that pins its hash.
    let stage_dir = Path::new(&contracts_dir)
        .parent()
        .unwrap_or_else(|| die("contracts directory has no parent"))
        .join(PROOF_DA_DIR)
        .join(format!("pw-payout-{}", candidate_id.to_hex()));
    fs::create_dir_all(&stage_dir)
        .unwrap_or_else(|e| die(format!("create {}: {e}", stage_dir.display())));
    let payout_path = stage_dir.join("payout.json").to_string_lossy().to_string();
    let mle_path = stage_dir
        .join("withdrawal_mle.json")
        .to_string_lossy()
        .to_string();
    write_private_bytes_at(
        Path::new(&payout_path),
        candidate.artifacts.payout_json.as_bytes(),
    );
    write_private_bytes_at(
        Path::new(&mle_path),
        candidate.artifacts.withdrawal_mle_json.as_bytes(),
    );

    if resume_action != PartialWithdrawalResumeAction::ContinueAfterPayout {
        let payout_kind = if is_native {
            L1CallKind::WithdrawNative
        } else {
            L1CallKind::WithdrawErc20
        };
        let current = store
            .active()
            .unwrap_or_else(|e| die(format!("payout store active: {e}")))
            .unwrap_or_else(|| die("payout store lost the active candidate"));
        // Reconcile BEFORE attempting a new forge simulation. Once the exact payout succeeds the
        // nullifier is used, so simulating the same withdrawal necessarily reverts; that normal
        // crash-after-mining state must still reach receipt recovery.
        let reconciled = current.payout_broadcast.as_ref().and_then(|intent| {
            reconcile_confirmed_l1_call(rpc, rollup, intent, &current.payout_tx_hashes, payout_kind)
                .map(|receipt| (receipt, intent.clone()))
        });
        let (receipt, tx_hash, intent) = if let Some((receipt, intent)) = reconciled {
            let hash = receipt.tx_hash.to_string();
            (receipt, hash, intent)
        } else {
            if chain_state.nullifier_used {
                die(
                    "withdrawal nullifier is already used, but no exact canonical payout receipt \
                     was found from the durable broadcast intent",
                );
            }
            // L1 pays a withdrawal proof only against a root that ends a finalized validity batch.
            // Refuse BEFORE simulating or journaling, so an early run leaves nothing to reconcile.
            let gate = read_durable_l1_checkpoint(rpc, chain_id);
            let anchor_finalized = read_bool_view_at(
                rpc,
                rollup,
                "isFinalizedStateRoot(bytes32)",
                &anchor_root_hex,
                gate.block_number,
            );
            require_stable_durable_l1_checkpoint(rpc, &gate);
            if !anchor_finalized {
                die(format!(
                    "pw-finalize: {PW_ANCHOR_NOT_FINALIZED}: rollup {rollup} has not finalized \
                     state root {anchor_root_hex} (producer generation {} block {}) at durable L1 \
                     block {}; this run journaled and sent no payout transaction. Publish and \
                     acknowledge the validity candidate that ends at this anchor, then retry \
                     after the finalized head advances.",
                    candidate.artifacts.producer_anchor.generation,
                    candidate.artifacts.producer_anchor.block_number,
                    gate.block_number
                ));
            }
            let (calldata, calldata_hash) = build_partial_withdrawal_payout_calldata(
                &contracts_dir,
                chain_id,
                rpc,
                rollup,
                &payout_path,
                &mle_path,
                step,
            );
            let caller_hex = l1_signer.get().address();
            let caller = caller_hex
                .parse::<Address>()
                .unwrap_or_else(|e| die(format!("parse caller address: {e}")));
            let intent = if let Some(intent) = current.payout_broadcast.clone() {
                if intent.caller != caller || intent.calldata_hash != calldata_hash {
                    die(
                        "persisted payout intent does not match the current signer or exact proof calldata",
                    );
                }
                intent
            } else {
                let authority = read_durable_l1_checkpoint(rpc, chain_id);
                let credit_before = read_pending_credit_at(
                    rpc,
                    rollup,
                    &current.artifacts.withdrawal,
                    authority.block_number,
                );
                require_stable_durable_l1_checkpoint(rpc, &authority);
                let intent = BroadcastIntent {
                    caller,
                    start_block: authority.block_number,
                    caller_nonce: read_account_nonce(rpc, &caller_hex, "latest"),
                    calldata_hash,
                    credit_before,
                };
                store
                    .mark_payout_broadcast(candidate_id, intent.clone())
                    .unwrap_or_else(|e| die(format!("persist payout intent: {e}")));
                intent
            };

            // Re-scan after the potentially expensive simulation to close the race with a pending
            // transaction mining while calldata was rebuilt.
            let current = store
                .active()
                .unwrap_or_else(|e| die(format!("payout store active: {e}")))
                .unwrap_or_else(|| die("payout store lost the active candidate"));
            if let Some(receipt) = reconcile_confirmed_l1_call(
                rpc,
                rollup,
                &intent,
                &current.payout_tx_hashes,
                payout_kind,
            ) {
                let hash = receipt.tx_hash.to_string();
                (receipt, hash, intent)
            } else {
                require_nonce_free_for_exact_rebroadcast(rpc, &caller_hex, intent.caller_nonce);
                // The calldata carries the withdrawal proof (261,130 hex characters measured), over
                // Linux's 131,071-byte argument limit: `cast send <rollup> <calldata>` cannot start
                // there. Sign here and send the raw transaction on stdin.
                let tx_hash = send_signed_call(
                    rpc,
                    l1_signer.get(),
                    chain_id,
                    &caller_hex,
                    rollup,
                    &calldata,
                    0,
                    intent.caller_nonce,
                    None,
                    "payout",
                );
                let tx_hash_b32 = tx_hash
                    .parse::<Bytes32>()
                    .unwrap_or_else(|e| die(format!("parse payout tx hash: {e}")));
                store
                    .record_payout_tx_hash(candidate_id, tx_hash_b32)
                    .unwrap_or_else(|e| die(format!("persist payout tx hash: {e}")));
                wait_for_l1_receipt(rpc, &tx_hash, "payout");
                (read_l1_receipt(rpc, &tx_hash, payout_kind), tx_hash, intent)
            }
        };

        // Confirm the exact successful receipt and its atomic postconditions: the anchor is a
        // finalized root, the proof-committed nullifier is consumed and the recipient's credit
        // rose by exactly the proof-committed amount.
        let finalized_anchor_observed = read_bool_view_at(
            rpc,
            rollup,
            "isFinalizedStateRoot(bytes32)",
            &anchor_root_hex,
            receipt.finalized_checkpoint.block_number,
        );
        let nullifier_used_observed = read_bool_view_at(
            rpc,
            rollup,
            "withdrawalNullifierUsed(bytes32)",
            &nullifier_hex,
            receipt.finalized_checkpoint.block_number,
        );
        let credit_after = read_pending_credit_at(
            rpc,
            rollup,
            &candidate.artifacts.withdrawal,
            receipt.finalized_checkpoint.block_number,
        );
        require_stable_durable_l1_checkpoint(rpc, &receipt.finalized_checkpoint);
        let confirmation = PayoutConfirmation {
            finalized_anchor_observed,
            nullifier_used_observed,
            credit_before: intent.credit_before,
            credit_after,
            receipt,
        };
        store
            .confirm_payout(candidate_id, confirmation)
            .unwrap_or_else(|e| die(format!("confirm payout: {e}")));
        eprintln!("pw-finalize: proof payout confirmed (tx {tx_hash}).");
    } else {
        eprintln!("pw-finalize: proof payout already confirmed; continuing to the pull leg");
    }

    // The exact-amount pull leg — only when THIS signer is the proved recipient (the store
    // enforces `intent.caller == recipient`); otherwise the recipient pulls its proof amount.
    let caller_hex = l1_signer.get().address();
    if caller_hex.to_lowercase() != recipient_hex.to_lowercase() {
        let handed_off = store
            .mark_recipient_pull_delegated(candidate_id)
            .unwrap_or_else(|e| die(format!("persist external recipient handoff: {e}")));
        eprintln!(
            "pw-finalize: payout credited {recipient_hex}; that account pulls it with \
             the matching native/ERC-20 pull (this signer is {caller_hex}). Local workflow COMPLETE."
        );
        print_pw_finalize_result(&handed_off);
        return;
    }
    let candidate = store
        .active()
        .unwrap_or_else(|e| die(format!("payout store active: {e}")))
        .unwrap_or_else(|| die("payout store lost the active candidate"));
    if candidate.pull_confirmation.is_some() {
        eprintln!("pw-finalize: pull already confirmed. Done.");
        print_pw_finalize_result(&candidate);
        return;
    }
    let _payout_conf = candidate
        .payout_confirmation
        .clone()
        .unwrap_or_else(|| die("pull before payout confirmation"));
    let pull_amount = candidate.artifacts.withdrawal.amount.to_string();
    let pull_calldata_owned = if is_native {
        cast(&["calldata", "withdraw(uint256)", &pull_amount])
    } else {
        let token_index = candidate.artifacts.withdrawal.token_index.to_string();
        cast(&[
            "calldata",
            "withdrawToken(uint32,uint256)",
            &token_index,
            &pull_amount,
        ])
    };
    let pull_calldata = pull_calldata_owned.trim();
    let calldata_hash = intmax3_zkp::l1_raw_transaction::keccak256_hex(pull_calldata)
        .unwrap_or_else(|e| die(format!("pull calldata: {e}")))
        .parse::<Bytes32>()
        .unwrap_or_else(|e| die(format!("keccak pull calldata: {e}")));
    let intent = if let Some(intent) = candidate.pull_broadcast.clone() {
        if intent.caller != recipient
            || intent.calldata_hash != calldata_hash
            || intent.credit_before < candidate.artifacts.withdrawal.amount
        {
            die("persisted pull intent differs from the proved recipient/calldata or lacks credit");
        }
        intent
    } else {
        let authority = read_durable_l1_checkpoint(rpc, chain_id);
        let current_credit = read_pending_credit_at(
            rpc,
            rollup,
            &candidate.artifacts.withdrawal,
            authority.block_number,
        );
        require_stable_durable_l1_checkpoint(rpc, &authority);
        if current_credit < candidate.artifacts.withdrawal.amount {
            die(format!(
                "recipient has insufficient credit before exact pull: needs {}, observed {}",
                candidate.artifacts.withdrawal.amount, current_credit
            ));
        }
        let intent = BroadcastIntent {
            caller: recipient,
            start_block: authority.block_number,
            caller_nonce: read_account_nonce(rpc, &caller_hex, "latest"),
            calldata_hash,
            credit_before: current_credit,
        };
        store
            .mark_pull_broadcast(candidate.candidate_id, intent.clone())
            .unwrap_or_else(|e| die(format!("persist pull intent: {e}")));
        intent
    };
    let pull_kind = if is_native {
        L1CallKind::PullNative
    } else {
        L1CallKind::PullErc20
    };
    let current = store
        .active()
        .unwrap_or_else(|e| die(format!("payout store active: {e}")))
        .unwrap_or_else(|| die("payout store lost the active candidate"));
    let (receipt, tx_hash) = if let Some(receipt) =
        reconcile_confirmed_l1_call(rpc, rollup, &intent, &current.pull_tx_hashes, pull_kind)
    {
        let hash = receipt.tx_hash.to_string();
        (receipt, hash)
    } else {
        let authority = read_durable_l1_checkpoint(rpc, chain_id);
        let credit = read_pending_credit_at(
            rpc,
            rollup,
            &candidate.artifacts.withdrawal,
            authority.block_number,
        );
        require_stable_durable_l1_checkpoint(rpc, &authority);
        if credit < candidate.artifacts.withdrawal.amount {
            die(format!(
                "pull credit fell below the exact signed amount without a canonical receipt: needs {}, observed {}",
                candidate.artifacts.withdrawal.amount, credit
            ));
        }
        require_nonce_free_for_exact_rebroadcast(rpc, &caller_hex, intent.caller_nonce);
        let nonce_arg = intent.caller_nonce.to_string();
        let send_out = cast_signed(
            rpc,
            l1_signer.get(),
            &[
                "send",
                rollup,
                pull_calldata,
                "--nonce",
                &nonce_arg,
                "--json",
            ],
        );
        let tx_hash = extract_tx_hash(&send_out);
        let tx_hash_b32 = tx_hash
            .parse::<Bytes32>()
            .unwrap_or_else(|e| die(format!("parse pull tx hash: {e}")));
        store
            .record_pull_tx_hash(candidate.candidate_id, tx_hash_b32)
            .unwrap_or_else(|e| die(format!("persist pull tx hash: {e}")));
        (read_l1_receipt(rpc, &tx_hash, pull_kind), tx_hash)
    };
    let credit_after = read_pending_credit_at(
        rpc,
        rollup,
        &candidate.artifacts.withdrawal,
        receipt.finalized_checkpoint.block_number,
    );
    require_stable_durable_l1_checkpoint(rpc, &receipt.finalized_checkpoint);
    let done = store
        .confirm_pull(
            candidate.candidate_id,
            PullConfirmation {
                credit_before: intent.credit_before,
                credit_after,
                receipt,
            },
        )
        .unwrap_or_else(|e| die(format!("confirm pull: {e}")));
    eprintln!("pw-finalize: recipient pull confirmed (tx {tx_hash}). Partial withdrawal COMPLETE.");
    print_pw_finalize_result(&done);
}

pub(crate) fn build_partial_withdrawal_payout_calldata(
    contracts_dir: &str,
    chain_id: u64,
    rpc: &str,
    rollup: &str,
    payout_path: &str,
    mle_path: &str,
    step: &str,
) -> (String, Bytes32) {
    let dry_root = std::env::temp_dir().join(format!(
        "intmax-pw-dry-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_else(|e| die(e))
            .as_nanos()
    ));
    fs::create_dir(&dry_root)
        .unwrap_or_else(|e| die(format!("create payout dry-run directory: {e}")));
    let mut forge = Command::new("forge");
    forge
        .current_dir(contracts_dir)
        .env("FOUNDRY_BROADCAST", &dry_root)
        .env("ROLLUP", rollup)
        .env("PW_PAYOUT_PATH", payout_path)
        .env("PW_MLE_PATH", mle_path)
        .args([
            "script",
            "script/RunPartialWithdrawalPayout.s.sol",
            "--sig",
            step,
            "--rpc-url",
            rpc,
            "--code-size-limit",
            "50000",
        ]);
    let out = forge
        .output()
        .unwrap_or_else(|e| die(format!("forge payout dry-run failed to start: {e}")));
    if !out.status.success() {
        die(format!(
            "forge payout dry-run FAILED:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let function = step
        .strip_suffix("()")
        .unwrap_or_else(|| die("invalid payout step"));
    let directory = dry_root.join(format!(
        "RunPartialWithdrawalPayout.s.sol/{chain_id}/dry-run"
    ));
    // Current Forge names --sig journals after the entry function; older releases used run.
    // An invocation-specific directory prevents consuming a stale or another channel's dry run.
    let named = directory.join(format!("{function}-latest.json"));
    let file = if named.exists() {
        named
    } else {
        directory.join("run-latest.json")
    };
    let dry = fs::read_to_string(&file).unwrap_or_else(|e| {
        die(format!(
            "read payout dry-run journal {}: {e}",
            file.display()
        ))
    });
    let dry: serde_json::Value = serde_json::from_str(&dry)
        .unwrap_or_else(|e| die(format!("parse payout dry-run journal: {e}")));
    if dry["transactions"].as_array().map(Vec::len) != Some(1) {
        die("payout dry-run must contain exactly one transaction");
    }
    let tx = &dry["transactions"][0]["transaction"];
    let calldata = tx["input"]
        .as_str()
        .or_else(|| tx["data"].as_str())
        .unwrap_or_else(|| die("payout dry-run journal has no calldata"))
        .to_string();
    let dry_to = tx["to"].as_str().unwrap_or_default();
    if !dry_to.eq_ignore_ascii_case(rollup) {
        die(format!(
            "payout dry-run targets {dry_to}, expected the rollup {rollup}"
        ));
    }
    // Hashed here: `cast keccak <calldata>` cannot start on Linux (the calldata is over the
    // 131,071-byte argument limit).
    let calldata_hash = intmax3_zkp::l1_raw_transaction::keccak256_hex(&calldata)
        .unwrap_or_else(|e| die(format!("payout calldata: {e}")))
        .parse::<Bytes32>()
        .unwrap_or_else(|e| die(format!("keccak payout calldata: {e}")));
    (calldata, calldata_hash)
}

pub(crate) fn read_pending_credit_at(
    rpc: &str,
    rollup: &str,
    withdrawal: &Withdrawal,
    block_number: u64,
) -> U256 {
    let recipient = withdrawal.recipient.to_string();
    let block = format!("0x{block_number:x}");
    let raw = if withdrawal.token_index == 0 {
        cast(&[
            "call",
            rollup,
            "pendingWithdrawals(address)",
            &recipient,
            "--block",
            &block,
            "--rpc-url",
            rpc,
        ])
    } else {
        let token_index = withdrawal.token_index.to_string();
        cast(&[
            "call",
            rollup,
            "pendingTokenWithdrawals(uint32,address)",
            &token_index,
            &recipient,
            "--block",
            &block,
            "--rpc-url",
            rpc,
        ])
    };
    Bytes32::from_hex(raw.trim())
        .map(U256::from)
        .unwrap_or_else(|e| die(format!("parse pending withdrawal credit: {e:?}")))
}

pub(crate) fn read_partial_withdrawal_onchain_state(
    rpc: &str,
    rollup: &str,
    nullifier: &str,
    block_number: u64,
) -> intmax3_zkp::partial_withdrawal_payout::PartialWithdrawalOnchainState {
    intmax3_zkp::partial_withdrawal_payout::PartialWithdrawalOnchainState {
        nullifier_used: read_bool_view_at(
            rpc,
            rollup,
            "withdrawalNullifierUsed(bytes32)",
            nullifier,
            block_number,
        ),
    }
}
