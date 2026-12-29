//! The full-withdrawal pipeline: proof-DA posting, the operation journal and its L1 calls.

use super::*;

// ───────────────────────────────────────────────────────────────────────────────────────────────
// A-3 P4: `withdraw` — move the channel's native funds from the rollup to the manager.
//
// Full pipeline (this drives, against a LIVE rollup, the exact sequence proved+verified in
// `contracts/test/WithdrawNativeE2E.t.sol::_runLifecycleThroughFinalize`):
//   build_channel_withdrawal (HEAVY proving, recipient = manager)
//     -> registerChannel (one-time; skipped if already registered)
//     -> deposit{value} (sent by the depositor = the funding key, so msg.sender matches the proof)
//     -> postBlockAndSubmit ×3 (EIP-4844 blob txs: registration / deposit / withdrawal blocks)
//     -> finalize (real validity MLE/WHIR proof; gates `finalizedStateRoots`)
//     -> withdrawNative (real withdrawal MLE/WHIR proof; credits pendingWithdrawals[manager])
//     -> pullChannelFunds (manager pulls its escrowed credit out of the rollup)
//
// SECURITY: soundness is entirely in-circuit + on-chain. `build_channel_withdrawal` self-verifies
// every proof and re-folds the withdrawal keccak chain before returning; on-chain, `finalize`
// re-derives the block-hash chain and verifies the validity proof, and `withdrawNative` re-folds
// the withdrawal set + gates on `finalizedStateRoots[ext_commitment]`. The CLI cannot choose any
// payout value — `withdrawal_payout.json` is the proof's committed public inputs. The depositor is
// pinned to the funding key's address so the on-chain `deposit()` `msg.sender` reproduces block 2's
// hash; a mismatch makes `finalize` revert (fail-closed). EIP-4844 blobs cannot be attached by a
// forge script, so `postBlockAndSubmit` is sent via `cast send --blob` (per
// docs/sepolia-smoke-runbook.md).
//
// Requires the rollup to be deployed with the (deterministic) validity VK + genesis and the
// withdrawal VK initialized; the VK is deterministic (only the proof is randomized by ZK blinding),
// so a pre-initialized VK accepts the freshly-generated proof.
//
// env: ROLLUP (rollup addr; falls back to channel_backing.json), INTMAX_CHANNEL (channel id),
//      INTMAX_L1_ACCOUNT (Foundry keystore account off-devnet; local Anvil may use its dev key),
//      WD_DEPOSIT_AMOUNT / WD_AMOUNT (native units; default 10 / 3).
pub(crate) const PROOF_DA_DIR: &str = "proof-da-output";
pub(crate) const PROOF_DA_FILE: &str = "validity-proof.bin";
pub(crate) const PROOF_DA_METADATA_FILE: &str = "validity-proof.json";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct ProofDaMetadata {
    pub(crate) codec: String,
    pub(crate) proof_hash: String,
    pub(crate) proof_length: u64,
    pub(crate) blob_count: u8,
}

pub(crate) const PROOF_DA_POST_JOURNAL_VERSION: u32 = 1;
pub(crate) const FULL_WITHDRAWAL_JOURNAL_VERSION: u32 = 1;
/// The bond a post must add as its `msg.value`. The rollup holds each producer's prepaid posting
/// bond and accepts a post only while it covers `baseStake` plus `postStake` for every unfinalized
/// post of the producer, this one included; the post tops up the shortfall. A rollup without the
/// bond (it bonded a fixed `postBlockStake` per post) is refused rather than posted to with a
/// guessed value.
pub(crate) fn rollup_bond_top_up(rpc: &str, rollup: &str, producer: &str) -> u64 {
    let output = Command::new("cast")
        .args(["call", rollup, "baseStake()(uint256)", "--rpc-url", rpc])
        .output()
        .unwrap_or_else(|error| die(format!("cast baseStake failed to start: {error}")));
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("revert") {
            die(format!(
                "rollup {rollup} predates the prepaid posting bond (it has no baseStake); post to it with the binaries it was deployed with"
            ));
        }
        die(format!("read the rollup's baseStake: {}", stderr.trim()));
    }
    let word = |raw: &str, what: &str| -> u128 {
        raw.split_whitespace()
            .next()
            .and_then(|value| value.parse::<u128>().ok())
            .unwrap_or_else(|| die(format!("the rollup's {what} is unreadable: {raw:?}")))
    };
    let base = word(
        &strip_cast_number_annotations(&String::from_utf8_lossy(&output.stdout)),
        "baseStake",
    );
    let per_post = word(
        &cast_call(rpc, rollup, "postStake()(uint256)", &[]),
        "postStake",
    );
    let bond = cast_call(
        rpc,
        rollup,
        "bonds(address)(uint96,uint48,uint48)",
        &[producer],
    );
    let fields: Vec<u128> = bond.lines().map(|line| word(line, "bond")).collect();
    let [balance, posted, released] = fields[..] else {
        die(format!(
            "the rollup's bond for {producer} is unreadable: {bond:?}"
        ))
    };
    let required = base + (posted + 1 - released) * per_post;
    u64::try_from(required.saturating_sub(balance))
        .unwrap_or_else(|_| die(format!("the bond top-up for {producer} does not fit a u64")))
}

/// Stable, semantic identity of one full-withdrawal lifecycle.  Unlike the validity proof hash,
/// these fields do not change when the randomized MLE/WHIR prover is invoked again.  There is one
/// journal slot per (chain, rollup, channel, depositor); changing any economic field while that
/// slot exists is refused rather than silently starting a second lifecycle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FullWithdrawalOperationKey {
    pub(crate) chain_id: u64,
    pub(crate) rollup: String,
    pub(crate) manager: String,
    pub(crate) depositor: String,
    pub(crate) channel_id: u32,
    pub(crate) integrated: bool,
    pub(crate) deposit_amount: u64,
    pub(crate) withdrawal_amount: u64,
    pub(crate) erc20_token_index: Option<u32>,
    pub(crate) erc20_amount: Option<u64>,
    pub(crate) erc20_token: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FullWithdrawalArtifactDigest {
    pub(crate) file_name: String,
    pub(crate) byte_length: u64,
    pub(crate) keccak256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FullWithdrawalArtifactManifest {
    pub(crate) files: Vec<FullWithdrawalArtifactDigest>,
    pub(crate) proof_da: ProofDaMetadata,
    pub(crate) final_state_root: String,
    pub(crate) native_withdrawal_nullifier: String,
    pub(crate) erc20_withdrawal_nullifier: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FullWithdrawalCallConfirmation {
    pub(crate) transaction_hash: String,
    pub(crate) block_hash: String,
    pub(crate) block_number: u64,
    pub(crate) finalized_checkpoint: intmax3_zkp::l1_finality::L1FinalizedCheckpoint,
}

/// A write-ahead L1 call.  Exact target/calldata/value and sender nonce are fsynced before the
/// first broadcast.  A restart first scans canonical finalized blocks for that exact tuple; it can
/// therefore bridge the otherwise unknowable crash between `eth_sendRawTransaction` succeeding
/// and the RPC response reaching this process without ever creating a duplicate deposit/payout.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FullWithdrawalCallIntent {
    pub(crate) caller: String,
    pub(crate) target: String,
    pub(crate) calldata: String,
    pub(crate) value: u64,
    pub(crate) caller_nonce: u64,
    pub(crate) start_block: u64,
    pub(crate) transaction_hashes: Vec<String>,
    pub(crate) confirmation: Option<FullWithdrawalCallConfirmation>,
    #[serde(default)]
    pub(crate) external_completion: Option<FullWithdrawalCallConfirmation>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FullWithdrawalOperationJournal {
    pub(crate) version: u32,
    pub(crate) key: FullWithdrawalOperationKey,
    pub(crate) artifacts: Option<FullWithdrawalArtifactManifest>,
    pub(crate) calls: BTreeMap<String, FullWithdrawalCallIntent>,
    pub(crate) complete: bool,
}

pub(crate) struct PersistedFullWithdrawalArtifacts {
    pub(crate) lifecycle_json: Vec<u8>,
    pub(crate) validity_mle_json: Vec<u8>,
    pub(crate) withdrawal_mle_json: Vec<u8>,
    pub(crate) payout_json: Vec<u8>,
    pub(crate) erc20_withdrawal_mle_json: Option<Vec<u8>>,
    pub(crate) erc20_payout_json: Option<Vec<u8>>,
    pub(crate) proof_da_path: PathBuf,
    pub(crate) proof_da_payload: Vec<u8>,
    pub(crate) proof_da: ProofDaMetadata,
}

pub(crate) struct DryRunL1Call {
    pub(crate) target: String,
    pub(crate) calldata: String,
    pub(crate) value: u64,
}

pub(crate) fn full_withdrawal_operation_dir(key: &FullWithdrawalOperationKey) -> PathBuf {
    // Deliberately exclude manager/amounts from the slot id.  Those values are compared against
    // `journal.key`, so changing them while a lifecycle is incomplete fails closed instead of
    // allocating a second slot and repeating the deposit.
    let scope = format!(
        "INTMAX3/FULL-WITHDRAWAL/v1|{}|{}|{}|{}",
        key.chain_id,
        key.rollup.to_ascii_lowercase(),
        key.channel_id,
        key.depositor.to_ascii_lowercase()
    );
    let digest = hex::encode(keccak_hash::keccak(scope.as_bytes()).0);
    Path::new(PROOF_DA_DIR).join(format!("withdrawal-operation-{digest}"))
}

pub(crate) fn load_or_create_full_withdrawal_operation(
    key: FullWithdrawalOperationKey,
) -> (PathBuf, PathBuf, FullWithdrawalOperationJournal) {
    let operation_dir = full_withdrawal_operation_dir(&key);
    let journal_path = operation_dir.join("operation.json");
    let journal = load_or_create_private_journal(
        &journal_path,
        |journal: &FullWithdrawalOperationJournal| {
            if journal.version != FULL_WITHDRAWAL_JOURNAL_VERSION || journal.key != key {
                die(format!(
                    "withdrawal operation slot {} already contains a different chain/rollup/channel/manager/amount/token lifecycle; refusing a second deposit",
                    journal_path.display()
                ));
            }
        },
        || FullWithdrawalOperationJournal {
            version: FULL_WITHDRAWAL_JOURNAL_VERSION,
            key: key.clone(),
            artifacts: None,
            calls: BTreeMap::new(),
            complete: false,
        },
    );
    (operation_dir, journal_path, journal)
}

pub(crate) fn full_withdrawal_artifact_digest(
    file_name: &str,
    bytes: &[u8],
) -> FullWithdrawalArtifactDigest {
    FullWithdrawalArtifactDigest {
        file_name: file_name.to_string(),
        byte_length: bytes.len() as u64,
        keccak256: format!("0x{}", hex::encode(keccak_hash::keccak(bytes).0)),
    }
}

pub(crate) fn persist_full_withdrawal_artifact(
    operation_dir: &Path,
    file_name: &str,
    bytes: &[u8],
) -> FullWithdrawalArtifactDigest {
    if file_name.contains('/') || file_name.contains('\\') || file_name.starts_with('.') {
        die(format!("unsafe withdrawal artifact filename {file_name:?}"));
    }
    write_private_bytes_at(&operation_dir.join(file_name), bytes);
    full_withdrawal_artifact_digest(file_name, bytes)
}

pub(crate) fn read_verified_full_withdrawal_artifact(
    operation_dir: &Path,
    manifest: &FullWithdrawalArtifactManifest,
    file_name: &str,
) -> Vec<u8> {
    let expected = manifest
        .files
        .iter()
        .find(|file| file.file_name == file_name)
        .unwrap_or_else(|| die(format!("withdrawal manifest is missing {file_name}")));
    let path = operation_dir.join(file_name);
    secure_private_path(&path);
    let bytes =
        fs::read(&path).unwrap_or_else(|error| die(format!("read {}: {error}", path.display())));
    let actual = full_withdrawal_artifact_digest(file_name, &bytes);
    if actual != *expected {
        die(format!(
            "persisted withdrawal artifact {} changed after its manifest was fsynced",
            path.display()
        ));
    }
    bytes
}

pub(crate) fn payout_nullifier(json: &[u8], what: &str) -> String {
    let value: serde_json::Value =
        serde_json::from_slice(json).unwrap_or_else(|error| die(format!("parse {what}: {error}")));
    value["withdrawals"][0]["nullifier"]
        .as_str()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| die(format!("{what} has no withdrawals[0].nullifier")))
        .to_string()
}

pub(crate) fn load_persisted_full_withdrawal_artifacts(
    operation_dir: &Path,
    manifest: &FullWithdrawalArtifactManifest,
) -> PersistedFullWithdrawalArtifacts {
    let lifecycle_json =
        read_verified_full_withdrawal_artifact(operation_dir, manifest, "lifecycle.json");
    let validity_mle_json = read_verified_full_withdrawal_artifact(
        operation_dir,
        manifest,
        "lifecycle_validity_mle.json",
    );
    let withdrawal_mle_json =
        read_verified_full_withdrawal_artifact(operation_dir, manifest, "withdrawal_mle.json");
    let payout_json =
        read_verified_full_withdrawal_artifact(operation_dir, manifest, "withdrawal_payout.json");
    let erc20_withdrawal_mle_json = manifest
        .files
        .iter()
        .any(|file| file.file_name == "erc20_withdrawal_mle.json")
        .then(|| {
            read_verified_full_withdrawal_artifact(
                operation_dir,
                manifest,
                "erc20_withdrawal_mle.json",
            )
        });
    let erc20_payout_json = manifest
        .files
        .iter()
        .any(|file| file.file_name == "erc20_withdrawal_payout.json")
        .then(|| {
            read_verified_full_withdrawal_artifact(
                operation_dir,
                manifest,
                "erc20_withdrawal_payout.json",
            )
        });
    if payout_nullifier(&payout_json, "withdrawal_payout.json")
        != manifest.native_withdrawal_nullifier
    {
        die("native withdrawal nullifier differs from the operation manifest");
    }
    match (&erc20_payout_json, &manifest.erc20_withdrawal_nullifier) {
        (Some(json), Some(expected))
            if payout_nullifier(json, "erc20_withdrawal_payout.json") == *expected => {}
        (None, None) => {}
        _ => die("ERC-20 withdrawal artifacts/nullifier differ from the operation manifest"),
    }
    let proof_da_payload =
        read_verified_full_withdrawal_artifact(operation_dir, manifest, PROOF_DA_FILE);
    let proof_da_metadata_bytes =
        read_verified_full_withdrawal_artifact(operation_dir, manifest, PROOF_DA_METADATA_FILE);
    let proof_da: ProofDaMetadata = serde_json::from_slice(&proof_da_metadata_bytes)
        .unwrap_or_else(|error| die(format!("parse persisted proof DA metadata: {error}")));
    if proof_da != manifest.proof_da
        || proof_da.proof_length != proof_da_payload.len() as u64
        || !same_hex_value(
            &proof_da.proof_hash,
            &format!(
                "0x{}",
                hex::encode(keccak_hash::keccak(&proof_da_payload).0)
            ),
        )
    {
        die("persisted proof DA payload/metadata differs from the operation manifest");
    }
    PersistedFullWithdrawalArtifacts {
        lifecycle_json,
        validity_mle_json,
        withdrawal_mle_json,
        payout_json,
        erc20_withdrawal_mle_json,
        erc20_payout_json,
        proof_da_path: operation_dir.join(PROOF_DA_FILE),
        proof_da_payload,
        proof_da,
    }
}

/// One blob post, persisted after signing and before publishing.  The raw network transaction
/// includes its blobs, commitments and KZG proofs, so a crash can never leave an unknowable
/// transaction between local intent and L1.  `receipt` is filled only after finalized canonical
/// read-back and exact `Submitted` event validation.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProofDaPostRoundJournal {
    pub(crate) round_index: usize,
    pub(crate) pending_chains_pin: String,
    pub(crate) calldata: String,
    pub(crate) raw_signed_transaction: String,
    pub(crate) transaction_hash: String,
    pub(crate) blob_versioned_hashes: Vec<String>,
    pub(crate) compact_sidecars: String,
    pub(crate) submission_id: Option<String>,
    pub(crate) receipt_block_hash: Option<String>,
    pub(crate) receipt_block_number: Option<u64>,
    pub(crate) finalized_checkpoint: Option<intmax3_zkp::l1_finality::L1FinalizedCheckpoint>,
    /// Set when the round was signed for `postBlockAndSubmitWithHeads` (the guarded post plus
    /// one head digest per sub-block): the rollup head this post must extend, read when the
    /// round was signed and bound into its calldata. Absent for the devnet-only unguarded
    /// endpoint (and every journal written before it existed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) guarded_predecessor: Option<GuardedPredecessor>,
    /// The `msg.value` the round was signed with: the bond top-up it needed when signed. Absent in
    /// every journal written for a rollup without the prepaid bond.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) value_wei: Option<u64>,
}

/// The exact rollup head (`blockNumber`, `blockHashChain`) a guarded post extends. The contract
/// checks it before taking the stake, so a post can never land on a head it was not built for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GuardedPredecessor {
    pub(crate) block_number: u64,
    pub(crate) block_hash_chain: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProofDaPostJournal {
    pub(crate) version: u32,
    pub(crate) chain_id: u64,
    pub(crate) rollup: String,
    pub(crate) submitter: String,
    pub(crate) proof_hash: String,
    pub(crate) proof_length: u32,
    pub(crate) state_root: String,
    pub(crate) rounds: Vec<ProofDaPostRoundJournal>,
}

pub(crate) fn same_hex_value(left: &str, right: &str) -> bool {
    left.trim_start_matches("0x")
        .eq_ignore_ascii_case(right.trim_start_matches("0x"))
}

pub(crate) fn validate_durable_checkpoint_advancement(
    stored: &intmax3_zkp::l1_finality::L1FinalizedCheckpoint,
    current: &intmax3_zkp::l1_finality::L1FinalizedCheckpoint,
) -> Result<(), String> {
    stored.validate()?;
    current.validate()?;
    if current.chain_id != stored.chain_id || current.source != stored.source {
        return Err("durable checkpoint changed chain or finality source".into());
    }
    if current.block_number < stored.block_number {
        return Err("durable checkpoint regressed".into());
    }
    if current.block_number == stored.block_number
        && (current.block_hash != stored.block_hash || current.parent_hash != stored.parent_hash)
    {
        return Err("durable checkpoint was replaced at the same height".into());
    }
    Ok(())
}

pub(crate) fn load_or_create_proof_da_post_journal(
    path: &Path,
    chain_id: u64,
    rollup: &str,
    submitter: &str,
    proof_hash: &str,
    proof_length: u32,
    state_root: &str,
    max_rounds: usize,
) -> ProofDaPostJournal {
    load_or_create_private_journal(
        path,
        |journal: &ProofDaPostJournal| {
            if journal.version != PROOF_DA_POST_JOURNAL_VERSION
                || journal.chain_id != chain_id
                || !same_hex_value(&journal.rollup, rollup)
                || !same_hex_value(&journal.submitter, submitter)
                || !same_hex_value(&journal.proof_hash, proof_hash)
                || journal.proof_length != proof_length
                || !same_hex_value(&journal.state_root, state_root)
                || journal.rounds.len() > max_rounds
                || journal
                    .rounds
                    .iter()
                    .enumerate()
                    .any(|(index, round)| round.round_index != index)
            {
                die(format!(
                    "proof-DA journal {} does not describe this exact chain/rollup/proof lifecycle",
                    path.display()
                ));
            }
        },
        || ProofDaPostJournal {
            version: PROOF_DA_POST_JOURNAL_VERSION,
            chain_id,
            rollup: rollup.to_string(),
            submitter: submitter.to_string(),
            proof_hash: proof_hash.to_string(),
            proof_length,
            state_root: state_root.to_string(),
            rounds: Vec::new(),
        },
    )
}

/// Reads the private JSON journal at `path` and has `check` accept it (it ends the process
/// otherwise), or, when there is none, durably writes the one `create` returns.
pub(crate) fn load_or_create_private_journal<T: Serialize + for<'de> Deserialize<'de>>(
    path: &Path,
    check: impl FnOnce(&T),
    create: impl FnOnce() -> T,
) -> T {
    if path.exists() {
        secure_private_path(path);
        let bytes =
            fs::read(path).unwrap_or_else(|error| die(format!("read {}: {error}", path.display())));
        let journal: T = serde_json::from_slice(&bytes)
            .unwrap_or_else(|error| die(format!("parse {}: {error}", path.display())));
        check(&journal);
        return journal;
    }
    let journal = create();
    write_private_json_at(path, &journal);
    journal
}

pub(crate) fn stage_persisted_full_withdrawal_artifacts(
    artifacts: &PersistedFullWithdrawalArtifacts,
    contracts_dir: &Path,
) {
    let write = |path: &Path, bytes: &[u8]| {
        fs::write(path, bytes)
            .unwrap_or_else(|error| die(format!("stage {}: {error}", path.display())));
    };
    write(Path::new("lifecycle.json"), &artifacts.lifecycle_json);
    write(
        Path::new("lifecycle_validity_mle.json"),
        &artifacts.validity_mle_json,
    );
    write(
        Path::new("withdrawal_mle.json"),
        &artifacts.withdrawal_mle_json,
    );
    write(Path::new("withdrawal_payout.json"), &artifacts.payout_json);
    let data_dir = contracts_dir.join("test/data");
    write(
        &data_dir.join("sepolia_lifecycle.json"),
        &artifacts.lifecycle_json,
    );
    write(
        &data_dir.join("sepolia_lifecycle_validity_mle.json"),
        &artifacts.validity_mle_json,
    );
    write(
        &data_dir.join("sepolia_withdrawal_mle.json"),
        &artifacts.withdrawal_mle_json,
    );
    write(
        &data_dir.join("sepolia_withdrawal_payout.json"),
        &artifacts.payout_json,
    );
    match (
        &artifacts.erc20_withdrawal_mle_json,
        &artifacts.erc20_payout_json,
    ) {
        (Some(mle), Some(payout)) => {
            write(Path::new("erc20_withdrawal_mle.json"), mle);
            write(Path::new("erc20_withdrawal_payout.json"), payout);
            write(&data_dir.join("sepolia_erc20_withdrawal_mle.json"), mle);
            write(
                &data_dir.join("sepolia_erc20_withdrawal_payout.json"),
                payout,
            );
        }
        (None, None) => {}
        _ => die("persisted ERC-20 withdrawal artifact pair is incomplete"),
    }
}

pub(crate) fn run_close_materialized_call(
    contracts_dir: &Path,
    step: &str,
    journal_path: &Path,
    expected_target: &str,
    environment: &[(&str, &str)],
) -> DryRunL1Call {
    let materialize_step = match step {
        "attestProofDataStep()" => "materializeAttestProofDataCalldataStep()",
        "finalizeStep()" => "materializeFinalizeCalldataStep()",
        "withdrawNativeStep()" => "materializeWithdrawNativeCalldataStep()",
        "withdrawErc20Step()" => "materializeWithdrawErc20CalldataStep()",
        _ => die(format!(
            "no deterministic calldata materializer is defined for {step}"
        )),
    };
    let output_path = journal_path
        .parent()
        .unwrap_or_else(|| die("withdrawal journal has no operation directory"))
        .join(format!("{}.calldata", step.trim_end_matches("()")));
    // Forge runs in the contracts directory and resolves a relative path against it, outside the
    // `../proof-da-output/` write permission; hand it the absolute path of the operation file.
    let output_path = std::path::absolute(&output_path)
        .unwrap_or_else(|error| die(format!("resolve {}: {error}", output_path.display())));
    // Poison any stale helper output before running Forge.  Only a successful script that replaces
    // this sentinel with valid hex can cross the durable-intent boundary below.
    write_private_bytes_at(&output_path, b"INVALID");
    let mut forge = Command::new("forge");
    forge.current_dir(contracts_dir).args([
        "script",
        "script/RunClose.s.sol:RunClose",
        "--sig",
        materialize_step,
    ]);
    for (name, value) in environment {
        forge.env(name, value);
    }
    forge.env("CALLDATA_OUT", &output_path);
    let output = forge.output().unwrap_or_else(|error| {
        die(format!(
            "forge {step} calldata materializer failed to start: {error}"
        ))
    });
    if !output.status.success() {
        die(format!(
            "forge {step} calldata materialization FAILED before any broadcast:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let calldata = fs::read_to_string(&output_path)
        .unwrap_or_else(|error| die(format!("read {}: {error}", output_path.display())))
        .trim()
        .to_string();
    let body = calldata
        .strip_prefix("0x")
        .or_else(|| calldata.strip_prefix("0X"))
        .unwrap_or_else(|| {
            die(format!(
                "forge {step} materialized calldata has no 0x prefix"
            ))
        });
    if body.len() < 8 || body.len() % 2 != 0 || !body.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        die(format!("forge {step} materialized malformed calldata"));
    }
    DryRunL1Call {
        target: expected_target.to_string(),
        calldata,
        value: 0,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_run_close_full_withdrawal_step(
    contracts_dir: &Path,
    rpc: &str,
    chain_id: u64,
    signer: &L1Signer,
    journal_path: &Path,
    journal: &mut FullWithdrawalOperationJournal,
    journal_step: &str,
    forge_step: &str,
    expected_target: &str,
    environment: &[(&str, &str)],
    observation_start_block: Option<u64>,
) -> FullWithdrawalCallIntent {
    if let Some(intent) = journal.calls.get(journal_step).cloned() {
        if !same_hex_value(&intent.target, expected_target) {
            die(format!(
                "persisted {journal_step} target differs from the expected contract"
            ));
        }
        return intent;
    }
    let dry = run_close_materialized_call(
        contracts_dir,
        forge_step,
        journal_path,
        expected_target,
        environment,
    );
    if !same_hex_value(&dry.target, expected_target) {
        die(format!(
            "forge {forge_step} dry-run targets {}, expected {expected_target}",
            dry.target
        ));
    }
    ensure_full_withdrawal_call_intent(
        rpc,
        chain_id,
        signer,
        journal_path,
        journal,
        journal_step,
        &dry.target,
        &dry.calldata,
        dry.value,
        observation_start_block,
    )
}

/// Materialize the exact canonical v2 `compactProof.bytes` stream before any on-chain lifecycle
/// mutation. `cast send --blob --path` feeds these bytes to Foundry's SimpleCoder, which adds
/// its length header, losslessly packs 31 payload bytes per field element and splits it across
/// blobs. The Solidity script is the single ABI encoder; Rust independently re-checks its length,
/// keccak and expected blob count so a stale/malformed output cannot be posted.
pub(crate) fn prepare_validity_proof_da(contracts_dir: &Path) -> (PathBuf, ProofDaMetadata) {
    let repo_root = contracts_dir
        .parent()
        .unwrap_or_else(|| die("contracts checkout has no parent directory"));
    let output_dir = repo_root.join(PROOF_DA_DIR);
    fs::create_dir_all(&output_dir)
        .unwrap_or_else(|e| die(format!("create {}: {e}", output_dir.display())));

    let status = Command::new("forge")
        .current_dir(contracts_dir)
        .args([
            "script",
            "script/PrepareProofDa.s.sol:PrepareProofDa",
            "--sig",
            "run()",
        ])
        .status()
        .unwrap_or_else(|e| die(format!("forge proof-DA encoder failed to start: {e}")));
    if !status.success() {
        die("forge proof-DA encoder failed; no on-chain withdrawal step was attempted");
    }

    let payload_path = output_dir.join(PROOF_DA_FILE);
    let metadata_path = output_dir.join(PROOF_DA_METADATA_FILE);
    let payload = fs::read(&payload_path)
        .unwrap_or_else(|e| die(format!("read {}: {e}", payload_path.display())));
    let metadata: ProofDaMetadata = serde_json::from_slice(
        &fs::read(&metadata_path)
            .unwrap_or_else(|e| die(format!("read {}: {e}", metadata_path.display()))),
    )
    .unwrap_or_else(|e| die(format!("parse {}: {e}", metadata_path.display())));

    if metadata.codec != "alloy-simple-coder-v1" {
        die(format!("unsupported proof-DA codec {}", metadata.codec));
    }
    if payload.len() as u64 != metadata.proof_length {
        die(format!(
            "proof-DA length mismatch: file {} != metadata {}",
            payload.len(),
            metadata.proof_length
        ));
    }
    let actual_hash = format!("0x{}", hex::encode(keccak_hash::keccak(&payload).0));
    if !metadata.proof_hash.eq_ignore_ascii_case(&actual_hash) {
        die(format!(
            "proof-DA hash mismatch: file {actual_hash} != metadata {}",
            metadata.proof_hash
        ));
    }
    // SimpleCoder consumes one field element for the u64 length header, then ceil(len/31)
    // elements for payload. Each blob has exactly 4096 elements.
    let payload_elements = (payload.len() + 30) / 31;
    let expected_blobs = (1 + payload_elements).div_ceil(4096);
    if expected_blobs == 0 || expected_blobs > 2 || metadata.blob_count as usize != expected_blobs {
        die(format!(
            "proof-DA blob count mismatch/overflow: expected {expected_blobs}, metadata {}",
            metadata.blob_count
        ));
    }

    (payload_path, metadata)
}

/// Render a serde_json array of hex/decimal strings as a cast array literal `[a,b,c]`.
pub(crate) fn json_str_array(v: &serde_json::Value) -> String {
    let items: Vec<String> = v
        .as_array()
        .unwrap_or_else(|| die("expected JSON array"))
        .iter()
        .map(|e| {
            e.as_str()
                .unwrap_or_else(|| die("expected JSON string element"))
                .to_string()
        })
        .collect();
    format!("[{}]", items.join(","))
}

/// Render a serde_json array of numbers as a cast array literal `[1,2]`.
pub(crate) fn json_num_array(v: &serde_json::Value) -> String {
    let items: Vec<String> = v
        .as_array()
        .unwrap_or_else(|| die("expected JSON array"))
        .iter()
        .map(|e| {
            e.as_u64()
                .unwrap_or_else(|| die("expected JSON number element"))
                .to_string()
        })
        .collect();
    format!("[{}]", items.join(","))
}

pub(crate) fn lifecycle_registration_commitment(registration: &serde_json::Value) -> String {
    let active = registration["member_pk_gs"]
        .as_array()
        .unwrap_or_else(|| die("registration.member_pk_gs must be an array"));
    if active.is_empty() || active.len() > MAX_SIG_CLUSTER {
        die("registration.member_pk_gs has an invalid cosigner count");
    }
    let mut hashes = [Bytes32::default(); MAX_SIG_CLUSTER];
    for (index, value) in active.iter().enumerate() {
        hashes[index] = value
            .as_str()
            .unwrap_or_else(|| die("registration.member_pk_gs entry is not a string"))
            .parse::<Bytes32>()
            .unwrap_or_else(|error| die(format!("parse registration pk_g: {error}")));
    }
    close_member_set_commitment(&hashes, active.len() as u8).to_string()
}

pub(crate) fn decode_signed_blob_transaction(raw_transaction: &str) -> DecodedBlobTransaction {
    let raw = raw_transaction.trim();
    if raw.len() < 4
        || raw.len() > 2 * 1024 * 1024
        || !raw.starts_with("0x03")
        || !raw[2..].bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        die("cast mktx returned a malformed or oversized signed blob transaction");
    }
    let mut child = Command::new("cast")
        .args(["decode-transaction", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| die(format!("cast decode-transaction failed to start: {error}")));
    child
        .stdin
        .take()
        .expect("piped cast decoder stdin")
        .write_all(raw.as_bytes())
        .unwrap_or_else(|error| die(format!("write signed transaction to cast decoder: {error}")));
    let output = child
        .wait_with_output()
        .unwrap_or_else(|error| die(format!("wait for cast transaction decoder: {error}")));
    if !output.status.success() || output.stdout.len() > 2 * 1024 * 1024 {
        die(format!(
            "cast decode-transaction rejected the signed blob transaction: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| die(format!("parse decoded signed blob transaction: {error}")))
}

pub(crate) const ZERO_HEAD_DIGEST: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000000";

/// The `headDigests[0]` argument of a one-sub-block post, read from a lifecycle block: the IMCH
/// digest of the head the sub-block's members N-of-N signed, zero when it names no signer.
///
/// SECURITY (Immunefi #104962): the validity circuit seals the chain value of every block that
/// applies a member signature with this digest, and `IntmaxRollup` seals a posted sub-block only
/// with the digest it is handed (it refuses a signed sub-block without one). The digest and the
/// signer slots must therefore agree before anything is signed; a lifecycle written before the
/// seal existed carries no `head_digest` and cannot be posted.
pub(crate) fn lifecycle_block_head_digest(
    block: &serde_json::Value,
    key_ids: &str,
    i: usize,
) -> String {
    let head_digest = match block.get("head_digest") {
        None | Some(serde_json::Value::Null) => ZERO_HEAD_DIGEST.to_string(),
        Some(value) => value
            .as_str()
            .unwrap_or_else(|| die(format!("block {i} head_digest is not a string")))
            .to_string(),
    };
    let digits = head_digest
        .strip_prefix("0x")
        .unwrap_or_else(|| die(format!("block {i} head_digest is not 0x-prefixed hex")));
    if digits.len() != 64 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        die(format!("block {i} head_digest is not a 32-byte hex word"));
    }
    let has_head_digest = digits.bytes().any(|byte| byte != b'0');
    let names_signer = key_ids
        .trim_matches(|c| c == '[' || c == ']')
        .split(',')
        .any(|key_id| !key_id.trim().is_empty() && key_id.trim() != "0");
    if has_head_digest != names_signer {
        die(format!(
            "block {i} names a signer = {names_signer} but its head_digest is {}: a signed \
             sub-block is sealed with the digest of the head its members signed (Immunefi \
             #104962); a lifecycle generated before that seal must be regenerated",
            if has_head_digest {
                "nonzero"
            } else {
                "absent/zero"
            }
        ));
    }
    head_digest
}

/// `postBlockAndSubmitWithHeads` (the guarded post plus one head digest per sub-block) with the
/// predecessor head, or the devnet-only unguarded endpoint, which carries no head digest and
/// therefore only ever posts a sub-block that names no signer.
pub(crate) fn blob_post_call_args(
    sub_block: &str,
    head_digest: &str,
    proof_hash: &str,
    proof_length: u32,
    state_root: &str,
    pending_pin: &str,
    guarded_predecessor: Option<&GuardedPredecessor>,
) -> Vec<String> {
    const POST_SIG: &str =
        "postBlockAndSubmit((uint32,uint64,bytes32,uint32[])[],bytes32,uint32,bytes32,bytes32)";
    const HEADS_POST_SIG: &str = "postBlockAndSubmitWithHeads((uint32,uint64,bytes32,uint32[])[],bytes32[],bytes32,uint32,bytes32,bytes32,uint64,bytes32)";
    let mut args = match guarded_predecessor {
        Some(_) => vec![
            HEADS_POST_SIG.to_string(),
            sub_block.to_string(),
            format!("[{head_digest}]"),
        ],
        None => {
            if head_digest != ZERO_HEAD_DIGEST {
                die(
                    "a sub-block that names a signer must be posted with its head digest \
                     through postBlockAndSubmitWithHeads (Immunefi #104962)",
                );
            }
            vec![POST_SIG.to_string(), sub_block.to_string()]
        }
    };
    args.extend([
        proof_hash.to_string(),
        proof_length.to_string(),
        state_root.to_string(),
        pending_pin.to_string(),
    ]);
    if let Some(predecessor) = guarded_predecessor {
        args.push(predecessor.block_number.to_string());
        args.push(predecessor.block_hash_chain.clone());
    }
    args
}

pub(crate) fn blob_post_calldata(
    sub_block: &str,
    head_digest: &str,
    proof_hash: &str,
    proof_length: u32,
    state_root: &str,
    pending_pin: &str,
    guarded_predecessor: Option<&GuardedPredecessor>,
) -> String {
    let args = blob_post_call_args(
        sub_block,
        head_digest,
        proof_hash,
        proof_length,
        state_root,
        pending_pin,
        guarded_predecessor,
    );
    let mut argv = vec!["calldata"];
    argv.extend(args.iter().map(String::as_str));
    cast(&argv).trim().to_string()
}

pub(crate) fn sign_blob_post(
    rollup: &str,
    signer: &L1Signer,
    rpc: &str,
    sub_block: &str,
    head_digest: &str,
    proof_da_path: &str,
    proof_hash: &str,
    proof_length: u32,
    state_root: &str,
    pending_pin: &str,
    guarded_predecessor: Option<&GuardedPredecessor>,
    value: u64,
) -> (String, String) {
    let intended_calldata = blob_post_calldata(
        sub_block,
        head_digest,
        proof_hash,
        proof_length,
        state_root,
        pending_pin,
        guarded_predecessor,
    );
    let mut command = Command::new("cast");
    command.args(["mktx", rollup]);
    command.args(blob_post_call_args(
        sub_block,
        head_digest,
        proof_hash,
        proof_length,
        state_root,
        pending_pin,
        guarded_predecessor,
    ));
    let value = value.to_string();
    command.args([
        "--value",
        &value,
        "--blob",
        "--path",
        proof_da_path,
        "--rpc-url",
        rpc,
        "--json",
    ]);
    signer.append_to_command(&mut command);
    let output = command
        .output()
        .unwrap_or_else(|error| die(format!("cast mktx blob post failed to start: {error}")));
    if !output.status.success() {
        die(format!(
            "cast mktx blob post failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let raw = String::from_utf8(output.stdout)
        .unwrap_or_else(|error| die(format!("signed blob transaction is not UTF-8 hex: {error}")))
        .trim()
        .to_string();
    (raw, intended_calldata)
}

pub(crate) fn rpc_knows_transaction(rpc: &str, tx_hash: &str) -> bool {
    let output = Command::new("cast")
        .args(["rpc", "eth_getTransactionByHash", tx_hash, "--rpc-url", rpc])
        .output()
        .unwrap_or_else(|error| die(format!("query blob transaction failed to start: {error}")));
    output.status.success()
        && serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .is_ok_and(|value| !value.is_null())
}

/// Sign a call of `calldata` on `to` at `nonce` and broadcast it, the calldata never on a command
/// line: a proof-carrying call is over Linux's 131,071-byte argument limit, where `cast send <to>
/// <calldata>` fails with E2BIG. The signed bytes are checked against every requested field and
/// the signer before they are sent. Returns the transaction hash.
#[allow(clippy::too_many_arguments)]
pub(crate) fn send_signed_call(
    rpc: &str,
    signer: &L1Signer,
    chain_id: u64,
    from: &str,
    to: &str,
    calldata: &str,
    value: u128,
    nonce: u64,
    gas_limit_floor: Option<u64>,
    what: &str,
) -> String {
    use intmax3_zkp::l1_raw_transaction::{
        CallTransaction, decode_hex, send_raw_transaction, sign_call,
    };
    let data = decode_hex(calldata).unwrap_or_else(|e| die(format!("{what} calldata: {e}")));
    let signed = sign_call(
        rpc,
        &CallTransaction {
            chain_id,
            from,
            to,
            value,
            data: &data,
            nonce: Some(nonce),
            gas_limit_floor,
        },
        &|command| signer.append_to_command(command),
    )
    .unwrap_or_else(|e| die(format!("sign {what} transaction: {e}")));
    // SECURITY (hunt-3 H4-08): the gas limit is one RPC's `eth_estimateGas` answer and the signer
    // pays for whatever limit it signs. Nothing above the per-transaction cap is broadcast (the
    // same cap `publish-wallet-validity` applies; a chain that enforces EIP-7825 would refuse it).
    if let Some(cap) = l1_tx_gas_limit_cap().filter(|cap| signed.gas_limit > *cap) {
        die(format!(
            "{what}: the RPC estimated a gas limit of {}, above the {cap} per-transaction cap; \
             not sent (L1_TX_GAS_LIMIT_CAP=0 lifts the cap on a chain that does not enforce one)",
            signed.gas_limit
        ));
    }
    match send_raw_transaction(rpc, &signed.raw) {
        Ok(published) if published.eq_ignore_ascii_case(&signed.hash) => {}
        Ok(published) => die(format!(
            "RPC reported {what} transaction {published}; signed {}",
            signed.hash
        )),
        // A node may accept the transaction and then fail to answer.
        Err(error) if rpc_knows_transaction(rpc, &signed.hash) => {
            eprintln!("{what}: the RPC knows {} after: {error}", signed.hash);
        }
        Err(error) => die(format!("publish {what} transaction: {error}")),
    }
    signed.hash
}

/// The calls `l1-call` signs: the permissionless, proof-carrying calls of the close satellite
/// that this tree's own flows send through it. Each takes `(manager, proof)` and does only what
/// its proof shows, for whoever sends it.
pub(crate) const L1_CALL_ALLOWED_SIGNATURES: [&str; 4] = [
    "attestSignedHeadBacking(address,bytes)",
    "materializeSignedHead(address,bytes)",
    "claimLateDeposit(address,bytes)",
    "claimLateIncoming(address,bytes)",
];

/// SECURITY (hunt-3 H4-08): `l1-call` signs with the configured L1 signer, so it must not be a
/// way to make that account send an arbitrary call (a token transfer, a bond withdrawal, an
/// admin call) on the word of whoever writes its stdin. Only the selectors above are signed.
pub(crate) fn require_l1_call_selector(calldata: &str) -> Result<(), String> {
    let selector = calldata
        .trim_start_matches("0x")
        .get(..8)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if L1_CALL_ALLOWED_SIGNATURES
        .iter()
        .any(|signature| hex::encode(&keccak_hash::keccak(signature.as_bytes()).0[..4]) == selector)
    {
        return Ok(());
    }
    Err(format!(
        "l1-call: REFUSING selector 0x{selector}; this command signs only \
         {L1_CALL_ALLOWED_SIGNATURES:?}"
    ))
}

pub(crate) fn wait_for_l1_receipt(rpc: &str, tx_hash: &str, what: &str) {
    for _ in 0..300 {
        if try_blob_receipt(rpc, tx_hash).is_some_and(|receipt| receipt.is_object()) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
    die(format!(
        "{what} transaction {tx_hash} has no receipt after 15 minutes; a retry reconciles it"
    ));
}

pub(crate) fn full_withdrawal_intent_tx_hash_in_block(
    block: &serde_json::Value,
    intent: &FullWithdrawalCallIntent,
) -> Result<Option<String>, String> {
    let Some((transaction, target, calldata)) =
        sender_nonce_transaction(block, &intent.caller, intent.caller_nonce)?
    else {
        return Ok(None);
    };
    let value = json_u64_quantity(&transaction["value"], "transaction value")?;
    if !target.eq_ignore_ascii_case(&intent.target)
        || !same_hex_value(calldata, &intent.calldata)
        || value != intent.value
    {
        return Err(format!(
            "sender nonce {} was replaced: target={target}, value={value}",
            intent.caller_nonce
        ));
    }
    exact_transaction_hash(transaction).map(Some)
}

pub(crate) fn scan_finalized_full_withdrawal_intent(
    rpc: &str,
    intent: &FullWithdrawalCallIntent,
) -> Option<String> {
    scan_durable_blocks_for_intent(
        rpc,
        intent.start_block,
        "full-withdrawal transaction",
        |block| full_withdrawal_intent_tx_hash_in_block(block, intent),
    )
}

pub(crate) fn wait_for_finalized_full_withdrawal_call(
    rpc: &str,
    chain_id: u64,
    transaction_hash: &str,
    intent: &FullWithdrawalCallIntent,
) -> FullWithdrawalCallConfirmation {
    let timeout_secs = l1_finality_timeout_secs();
    let started = std::time::Instant::now();
    loop {
        if let Some(receipt) = try_blob_receipt(rpc, transaction_hash) {
            let receipt_hash = receipt["transactionHash"]
                .as_str()
                .unwrap_or_else(|| die("full-withdrawal receipt has no transactionHash"));
            let from = receipt["from"]
                .as_str()
                .unwrap_or_else(|| die("full-withdrawal receipt has no from"));
            let to = receipt["to"]
                .as_str()
                .unwrap_or_else(|| die("full-withdrawal receipt has no to"));
            if !same_hex_value(receipt_hash, transaction_hash)
                || !same_hex_value(from, &intent.caller)
                || !same_hex_value(to, &intent.target)
            {
                die("full-withdrawal receipt identity differs from the durable intent");
            }
            if !receipt_succeeded(&receipt) {
                die(format!(
                    "full-withdrawal transaction {transaction_hash} reverted; the operation journal is retained and no alternative call will be attempted"
                ));
            }

            let transaction_raw = cast(&["tx", transaction_hash, "--json", "--rpc-url", rpc]);
            let transaction: serde_json::Value = serde_json::from_str(transaction_raw.trim())
                .unwrap_or_else(|error| die(format!("parse full-withdrawal transaction: {error}")));
            let synthetic_block = serde_json::json!({ "transactions": [transaction] });
            match full_withdrawal_intent_tx_hash_in_block(&synthetic_block, intent) {
                Ok(Some(hash)) if same_hex_value(&hash, transaction_hash) => {}
                Ok(_) => die("full-withdrawal transaction does not match its durable intent"),
                Err(error) => die(format!("validate full-withdrawal transaction: {error}")),
            }

            let block_hash_text = receipt["blockHash"]
                .as_str()
                .unwrap_or_else(|| die("full-withdrawal receipt has no blockHash"));
            let block_hash = block_hash_text
                .parse::<Bytes32>()
                .unwrap_or_else(|error| die(format!("parse receipt block hash: {error}")));
            let block_number = receipt_quantity(&receipt, "blockNumber");
            let durable_before = read_durable_l1_checkpoint(rpc, chain_id);
            if let Some(finalized_checkpoint) = finalized_receipt_checkpoint(
                rpc,
                chain_id,
                transaction_hash,
                &receipt,
                block_number,
                block_hash,
                &durable_before,
                "full-withdrawal",
            ) {
                return FullWithdrawalCallConfirmation {
                    transaction_hash: transaction_hash.to_string(),
                    block_hash: block_hash_text.to_string(),
                    block_number,
                    finalized_checkpoint,
                };
            }
        }
        if started.elapsed().as_secs() >= timeout_secs {
            die(format!(
                "full-withdrawal transaction {transaction_hash} is not covered by a canonical durable head after {timeout_secs}s; its exact intent/nonce is safely persisted"
            ));
        }
        std::thread::sleep(std::time::Duration::from_secs(6));
    }
}

pub(crate) fn revalidate_full_withdrawal_confirmation(
    rpc: &str,
    chain_id: u64,
    intent: &FullWithdrawalCallIntent,
    stored: &FullWithdrawalCallConfirmation,
) {
    if !intent
        .transaction_hashes
        .iter()
        .any(|hash| same_hex_value(hash, &stored.transaction_hash))
    {
        die("full-withdrawal confirmation names a transaction outside its intent journal");
    }
    revalidate_l1_checkpoint(rpc, &stored.finalized_checkpoint);
    let reread =
        wait_for_finalized_full_withdrawal_call(rpc, chain_id, &stored.transaction_hash, intent);
    validate_durable_checkpoint_advancement(
        &stored.finalized_checkpoint,
        &reread.finalized_checkpoint,
    )
    .unwrap_or_else(|error| die(format!("full-withdrawal checkpoint progression: {error}")));
    // A later finalized head is expected.  Receipt identity must remain exact; requiring the head
    // struct itself to remain byte-identical would make every healthy restart fail as L1 advances.
    if !same_hex_value(&reread.transaction_hash, &stored.transaction_hash)
        || !same_hex_value(&reread.block_hash, &stored.block_hash)
        || reread.block_number != stored.block_number
    {
        die("stored full-withdrawal receipt changed or was orphaned");
    }
}

pub(crate) fn publish_full_withdrawal_call(
    rpc: &str,
    signer: &L1Signer,
    intent: &FullWithdrawalCallIntent,
    step: &str,
) -> String {
    // A withdrawal or attestation step carries its proof in calldata, over Linux's 131,071-byte
    // argument limit: `cast send <target> <calldata>` cannot start there. Sign here and send the
    // raw transaction on stdin (without waiting for the receipt, as `cast send --async`).
    let rpc_chain = rpc_chain_id(rpc);
    let hash = send_signed_call(
        rpc,
        signer,
        rpc_chain,
        &intent.caller,
        &intent.target,
        &intent.calldata,
        u128::from(intent.value),
        intent.caller_nonce,
        // `finalize` verifies the validity proof inside a try/catch and returns false when that
        // inner call fails, out of gas included, so the RPC's estimate is the gas of a REJECTED
        // finalize (measured on anvil: 4.78M used, `FinalizeRejected(MleVerificationFailed)`).
        // Sign it at the per-transaction cap; unused gas is not charged.
        (step == "finalize-validity")
            .then(|| l1_tx_gas_limit_cap().unwrap_or(EIP7825_TX_GAS_LIMIT_CAP)),
        "full-withdrawal call",
    );
    if hex_body(&hash, 64, "full-withdrawal transaction hash").len() != 64 {
        unreachable!("hex_body either validates or terminates")
    }
    hash
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn ensure_full_withdrawal_call_intent(
    rpc: &str,
    chain_id: u64,
    signer: &L1Signer,
    journal_path: &Path,
    journal: &mut FullWithdrawalOperationJournal,
    step: &str,
    target: &str,
    calldata: &str,
    value: u64,
    observation_start_block: Option<u64>,
) -> FullWithdrawalCallIntent {
    let caller = signer.address();
    if let Some(intent) = journal.calls.get(step) {
        if !same_hex_value(&intent.caller, &caller)
            || !same_hex_value(&intent.target, target)
            || !same_hex_value(&intent.calldata, calldata)
            || intent.value != value
        {
            die(format!(
                "full-withdrawal step {step} differs from its durable target/calldata/value intent"
            ));
        }
        return intent.clone();
    }

    let checkpoint = read_durable_l1_checkpoint(rpc, chain_id);
    require_stable_durable_l1_checkpoint(rpc, &checkpoint);
    let start_block = observation_start_block.unwrap_or(checkpoint.block_number);
    if start_block > checkpoint.block_number {
        die(format!(
            "full-withdrawal step {step} observation start {start_block} is ahead of durable L1 block {}",
            checkpoint.block_number
        ));
    }
    let intent = FullWithdrawalCallIntent {
        caller,
        target: target.to_string(),
        calldata: calldata.to_string(),
        value,
        caller_nonce: read_account_nonce(rpc, &signer.address(), "latest"),
        start_block,
        transaction_hashes: Vec::new(),
        confirmation: None,
        external_completion: None,
    };
    journal.calls.insert(step.to_string(), intent.clone());
    // Irreversible ordering: exact call + value + nonce reach durable storage before either an
    // observation of a permissionless equivalent or our first broadcast.
    write_private_json_at(journal_path, journal);
    intent
}

pub(crate) fn execute_full_withdrawal_call(
    rpc: &str,
    chain_id: u64,
    signer: &L1Signer,
    journal_path: &Path,
    journal: &mut FullWithdrawalOperationJournal,
    step: &str,
    target: &str,
    calldata: &str,
    value: u64,
) -> FullWithdrawalCallConfirmation {
    let caller = signer.address();
    let mut intent = ensure_full_withdrawal_call_intent(
        rpc,
        chain_id,
        signer,
        journal_path,
        journal,
        step,
        target,
        calldata,
        value,
        None,
    );
    if let Some(confirmation) = &intent.confirmation {
        revalidate_full_withdrawal_confirmation(rpc, chain_id, &intent, confirmation);
        return confirmation.clone();
    }

    let known = intent
        .transaction_hashes
        .iter()
        .rev()
        .find(|hash| rpc_knows_transaction(rpc, hash))
        .cloned();
    let transaction_hash = known
        .or_else(|| scan_finalized_full_withdrawal_intent(rpc, &intent))
        .unwrap_or_else(|| {
            require_nonce_free_for_exact_rebroadcast(rpc, &caller, intent.caller_nonce);
            let hash = publish_full_withdrawal_call(rpc, signer, &intent, step);
            intent.transaction_hashes.push(hash.clone());
            journal.calls.insert(step.to_string(), intent.clone());
            write_private_json_at(journal_path, journal);
            hash
        });
    if !intent
        .transaction_hashes
        .iter()
        .any(|hash| same_hex_value(hash, &transaction_hash))
    {
        intent.transaction_hashes.push(transaction_hash.clone());
        journal.calls.insert(step.to_string(), intent.clone());
        write_private_json_at(journal_path, journal);
    }
    let confirmation =
        wait_for_finalized_full_withdrawal_call(rpc, chain_id, &transaction_hash, &intent);
    intent.confirmation = Some(confirmation.clone());
    journal.calls.insert(step.to_string(), intent);
    write_private_json_at(journal_path, journal);
    confirmation
}

pub(crate) const NATIVE_WITHDRAWN_TOPIC0: &str =
    "0x0dcdc8824ca42304db65c0f3d90130322c57c0f555020903b0093ae53a63cb83";
pub(crate) const ERC20_WITHDRAWN_TOPIC0: &str =
    "0x8f44e01a37a9f44336a841309918a3d5ba2899c0707d8cbea326b68dfd84796e";
pub(crate) const CHANNEL_FUNDS_PULLED_TOPIC0: &str =
    "0x9553ce64219459d216d4165bfe5b52b4c4495e00b24a1fc57afcb4a0d38e5d50";
pub(crate) const FINALIZED_TOPIC0: &str =
    "0xa05a0e9561eff1f01a29e7a680d5957bb7312e5766a8da1f494b6d6ac18031f4";
pub(crate) const PROOF_DATA_ATTESTED_TOPIC0: &str =
    "0x7ede6b2f9f8a23acaf8c0e62b696ec12ae1bc8df6da2a0816238ee2909768993";

#[derive(Clone, Debug)]
pub(crate) enum FullWithdrawalEventExpectation {
    ProofDataAttested {
        rollup: String,
        submission_id: u64,
        submission_commitment: String,
        proof_hash: String,
        proof_length: u32,
    },
    Finalized {
        submission_id: u64,
        state_root: String,
    },
    NativeWithdrawn {
        recipient: String,
        amount: u64,
        nullifier: String,
        intmax_block_number: u64,
    },
    Erc20Withdrawn {
        recipient: String,
        token_index: u32,
        amount: u64,
        nullifier: String,
        intmax_block_number: u64,
    },
    ChannelFundsPulled {
        token_index: u32,
        minimum_amount: u64,
    },
}

impl FullWithdrawalEventExpectation {
    pub(crate) fn topic0(&self) -> &'static str {
        match self {
            Self::ProofDataAttested { .. } => PROOF_DATA_ATTESTED_TOPIC0,
            Self::Finalized { .. } => FINALIZED_TOPIC0,
            Self::NativeWithdrawn { .. } => NATIVE_WITHDRAWN_TOPIC0,
            Self::Erc20Withdrawn { .. } => ERC20_WITHDRAWN_TOPIC0,
            Self::ChannelFundsPulled { .. } => CHANNEL_FUNDS_PULLED_TOPIC0,
        }
    }

    pub(crate) fn matches(&self, log: &serde_json::Value) -> Result<bool, String> {
        if log["removed"].as_bool().unwrap_or(false) {
            return Ok(false);
        }
        let topics = log["topics"]
            .as_array()
            .ok_or_else(|| "event log has no topics".to_string())?;
        let topic = |index: usize| -> Result<&str, String> {
            topics
                .get(index)
                .and_then(|value| value.as_str())
                .ok_or_else(|| format!("event log has no topic {index}"))
        };
        if !same_hex_value(topic(0)?, self.topic0()) {
            return Ok(false);
        }
        let data = log["data"]
            .as_str()
            .ok_or_else(|| "event log has no data".to_string())?
            .trim_start_matches("0x");
        let address_topic_matches = |actual: &str, expected: &str| -> Result<bool, String> {
            let actual = hex_body(actual, 64, "indexed address topic");
            let expected = hex_body(expected, 40, "expected address");
            Ok(actual[..24].bytes().all(|byte| byte == b'0')
                && actual[24..].eq_ignore_ascii_case(expected))
        };
        match self {
            Self::ProofDataAttested {
                rollup,
                submission_id,
                submission_commitment,
                proof_hash,
                proof_length,
            } => Ok(address_topic_matches(topic(1)?, rollup)?
                && abi_word_u64(topic(2)?, "ProofDataAttested.submissionId") == *submission_id
                && same_hex_value(topic(3)?, submission_commitment)
                && same_hex_value(abi_word(data, 1), proof_hash)
                && abi_word_u64(abi_word(data, 2), "ProofDataAttested.proofLength")
                    == u64::from(*proof_length)),
            Self::Finalized {
                submission_id,
                state_root,
            } => Ok(
                abi_word_u64(topic(1)?, "Finalized.submissionId") == *submission_id
                    && same_hex_value(abi_word(data, 0), state_root),
            ),
            Self::NativeWithdrawn {
                recipient,
                amount,
                nullifier,
                intmax_block_number,
            } => Ok(address_topic_matches(topic(1)?, recipient)?
                && same_hex_value(topic(2)?, nullifier)
                && abi_word_u64(abi_word(data, 0), "NativeWithdrawn.amount") == *amount
                && abi_word_u64(abi_word(data, 1), "NativeWithdrawn.blockNumber")
                    == *intmax_block_number),
            Self::Erc20Withdrawn {
                recipient,
                token_index,
                amount,
                nullifier,
                intmax_block_number,
            } => Ok(address_topic_matches(topic(1)?, recipient)?
                && abi_word_u64(topic(2)?, "Erc20Withdrawn.tokenIndex") == u64::from(*token_index)
                && same_hex_value(topic(3)?, nullifier)
                && abi_word_u64(abi_word(data, 0), "Erc20Withdrawn.amount") == *amount
                && abi_word_u64(abi_word(data, 1), "Erc20Withdrawn.blockNumber")
                    == *intmax_block_number),
            Self::ChannelFundsPulled {
                token_index,
                minimum_amount,
            } => Ok(abi_word_u64(topic(1)?, "ChannelFundsPulled.tokenIndex")
                == u64::from(*token_index)
                && abi_word_u64(abi_word(data, 0), "ChannelFundsPulled.amount") >= *minimum_amount),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct FullWithdrawalDescriptor {
    pub(crate) recipient: String,
    pub(crate) token_index: u32,
    pub(crate) amount: u64,
    pub(crate) nullifier: String,
    pub(crate) intmax_block_number: u64,
}

pub(crate) fn full_withdrawal_descriptor(
    payout_json: &[u8],
    what: &str,
) -> FullWithdrawalDescriptor {
    let value: serde_json::Value = serde_json::from_slice(payout_json)
        .unwrap_or_else(|error| die(format!("parse {what}: {error}")));
    let withdrawal = &value["withdrawals"][0];
    FullWithdrawalDescriptor {
        recipient: withdrawal["recipient"]
            .as_str()
            .unwrap_or_else(|| die(format!("{what} has no recipient")))
            .to_string(),
        token_index: u32::try_from(
            withdrawal["token_index"]
                .as_u64()
                .unwrap_or_else(|| die(format!("{what} has no token_index"))),
        )
        .unwrap_or_else(|_| die(format!("{what} token_index exceeds u32"))),
        amount: withdrawal["amount"]
            .as_str()
            .unwrap_or_else(|| die(format!("{what} has no amount")))
            .parse()
            .unwrap_or_else(|error| die(format!("parse {what} amount: {error}"))),
        nullifier: withdrawal["nullifier"]
            .as_str()
            .unwrap_or_else(|| die(format!("{what} has no nullifier")))
            .to_string(),
        intmax_block_number: value["block_number"]
            .as_u64()
            .unwrap_or_else(|| die(format!("{what} has no block_number"))),
    }
}

pub(crate) fn proof_data_attestation_state(
    rpc: &str,
    rollup: &str,
    submission_id: u64,
    proof_hash: &str,
    proof_length: u32,
    block_number: Option<u64>,
) -> (String, String, bool) {
    let submission = submission_id.to_string();
    let kzg = block_number.map_or_else(
        || cast_call(rpc, rollup, "kzgVerifier()(address)", &[]),
        |block| cast_call_at(rpc, rollup, "kzgVerifier()(address)", &[], block),
    );
    let commitment = block_number.map_or_else(
        || {
            cast_call(
                rpc,
                rollup,
                "getCommitment(uint256)(bytes32)",
                &[&submission],
            )
        },
        |block| {
            cast_call_at(
                rpc,
                rollup,
                "getCommitment(uint256)(bytes32)",
                &[&submission],
                block,
            )
        },
    );
    if strip0x(&kzg).trim_matches('0').is_empty()
        || strip0x(&commitment).trim_matches('0').is_empty()
    {
        die("proof-DA attestation lookup found a zero verifier or submission commitment");
    }
    // `BlobKZGVerifier.isProofDataAttested` namespaces its lookup by msg.sender.  eth_call permits
    // an explicit `from`; using the rollup address reproduces the actual call context without
    // adding another byte to the EIP-170-constrained rollup runtime.
    let length = proof_length.to_string();
    let mut command = Command::new("cast");
    command.args([
        "call",
        &kzg,
        "isProofDataAttested(uint256,bytes32,bytes32,uint256)(bool)",
        &submission,
        &commitment,
        proof_hash,
        &length,
        "--from",
        rollup,
        "--rpc-url",
        rpc,
    ]);
    let block = block_number.map(|number| number.to_string());
    if let Some(block) = &block {
        command.args(["--block", block]);
    }
    let output = command
        .output()
        .unwrap_or_else(|error| die(format!("query proof-DA attestation: {error}")));
    if !output.status.success() {
        die(format!(
            "query proof-DA attestation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let attested = match String::from_utf8_lossy(&output.stdout).trim() {
        "true" => true,
        "false" => false,
        other => die(format!("proof-DA attestation returned {other:?}")),
    };
    (kzg, commitment, attested)
}

pub(crate) fn finalized_external_event_confirmation(
    rpc: &str,
    chain_id: u64,
    log: &serde_json::Value,
    intent: &FullWithdrawalCallIntent,
) -> FullWithdrawalCallConfirmation {
    let transaction_hash = log["transactionHash"]
        .as_str()
        .unwrap_or_else(|| die("external completion log has no transactionHash"));
    let block_hash_text = log["blockHash"]
        .as_str()
        .unwrap_or_else(|| die("external completion log has no blockHash"));
    let block_hash = block_hash_text
        .parse::<Bytes32>()
        .unwrap_or_else(|error| die(format!("parse external completion block hash: {error}")));
    let block_number = json_u64_quantity(&log["blockNumber"], "external event blockNumber")
        .unwrap_or_else(|error| die(error));
    let receipt = try_blob_receipt(rpc, transaction_hash)
        .unwrap_or_else(|| die("external completion event transaction has no mined receipt"));
    if !receipt_succeeded(&receipt)
        || !same_hex_value(
            receipt["transactionHash"].as_str().unwrap_or_default(),
            transaction_hash,
        )
        || !same_hex_value(
            receipt["blockHash"].as_str().unwrap_or_default(),
            block_hash_text,
        )
        || receipt_quantity(&receipt, "blockNumber") != block_number
    {
        die("external completion receipt identity/status differs from its event log");
    }
    // A matching event alone is not sufficient: the same contract may emit the same payout tuple
    // for another operation.  The transaction that carried it must be the exact target/calldata/
    // value we durably intended.  The sender is deliberately *not* pinned because these protocol
    // effects are permissionless and this branch exists to adopt a copied/front-run call.
    let transaction_raw = cast(&["tx", transaction_hash, "--json", "--rpc-url", rpc]);
    let transaction: serde_json::Value = serde_json::from_str(transaction_raw.trim())
        .unwrap_or_else(|error| die(format!("parse external-completion transaction: {error}")));
    let transaction_target = transaction["to"].as_str().unwrap_or_default();
    let transaction_calldata = transaction["input"]
        .as_str()
        .or_else(|| transaction["data"].as_str())
        .unwrap_or_else(|| die("external-completion transaction has no calldata"));
    let transaction_value = json_u64_quantity(
        &transaction["value"],
        "external-completion transaction value",
    )
    .unwrap_or_else(|error| die(error));
    if !same_hex_value(
        transaction["hash"].as_str().unwrap_or_default(),
        transaction_hash,
    ) || !same_hex_value(transaction_target, &intent.target)
        || !same_hex_value(transaction_calldata, &intent.calldata)
        || transaction_value != intent.value
        || !same_hex_value(
            transaction["blockHash"].as_str().unwrap_or_default(),
            block_hash_text,
        )
        || json_u64_quantity(
            &transaction["blockNumber"],
            "external-completion transaction blockNumber",
        )
        .unwrap_or_else(|error| die(error))
            != block_number
    {
        die(
            "external completion transaction differs from the durable target/calldata/value intent",
        );
    }
    let log_index = log["logIndex"].clone();
    let receipt_log = receipt["logs"]
        .as_array()
        .and_then(|logs| {
            logs.iter()
                .find(|candidate| candidate["logIndex"] == log_index)
        })
        .unwrap_or_else(|| die("external completion event is absent from its transaction receipt"));
    for field in [
        "address",
        "topics",
        "data",
        "transactionHash",
        "blockHash",
        "blockNumber",
    ] {
        if receipt_log[field] != log[field] {
            die(format!(
                "external completion event field {field} differs from its receipt"
            ));
        }
    }
    let durable_before = read_durable_l1_checkpoint(rpc, chain_id);
    let durable_after = finalized_receipt_checkpoint(
        rpc,
        chain_id,
        transaction_hash,
        &receipt,
        block_number,
        block_hash,
        &durable_before,
        "external completion",
    )
    .unwrap_or_else(|| {
        die("external completion is not canonical/final: its block is above the durable head")
    });
    FullWithdrawalCallConfirmation {
        transaction_hash: transaction_hash.to_string(),
        block_hash: block_hash_text.to_string(),
        block_number,
        finalized_checkpoint: durable_after,
    }
}

pub(crate) fn reconcile_external_full_withdrawal_effect(
    rpc: &str,
    chain_id: u64,
    journal_path: &Path,
    journal: &mut FullWithdrawalOperationJournal,
    step: &str,
    contract: &str,
    expectation: &FullWithdrawalEventExpectation,
) -> Option<FullWithdrawalCallConfirmation> {
    let intent = journal.calls.get(step)?.clone();
    if intent.confirmation.is_some() {
        return None;
    }
    let durable = read_durable_l1_checkpoint(rpc, chain_id);
    let filter = serde_json::json!({
        "fromBlock": format!("0x{:x}", intent.start_block),
        "toBlock": format!("0x{:x}", durable.block_number),
        "address": contract,
        "topics": [expectation.topic0()],
    })
    .to_string();
    let raw = cast(&["rpc", "eth_getLogs", &filter, "--rpc-url", rpc]);
    let logs: Vec<serde_json::Value> = serde_json::from_str(raw.trim())
        .unwrap_or_else(|error| die(format!("parse external-completion logs: {error}")));
    let mut matches = Vec::new();
    for log in logs {
        if expectation
            .matches(&log)
            .unwrap_or_else(|error| die(format!("parse external-completion event: {error}")))
        {
            matches.push(log);
        }
    }
    let stored = intent.external_completion.as_ref();
    let chosen = if let Some(stored) = stored {
        matches
            .into_iter()
            .find(|log| {
                same_hex_value(
                    log["transactionHash"].as_str().unwrap_or_default(),
                    &stored.transaction_hash,
                ) && same_hex_value(
                    log["blockHash"].as_str().unwrap_or_default(),
                    &stored.block_hash,
                ) && json_u64_quantity(&log["blockNumber"], "event block")
                    .ok()
                    .is_some_and(|number| number == stored.block_number)
            })
            .unwrap_or_else(|| die("stored external completion event disappeared or was replaced"))
    } else {
        matches.into_iter().max_by_key(|log| {
            (
                json_u64_quantity(&log["blockNumber"], "event block").unwrap_or(0),
                json_u64_quantity(&log["logIndex"], "event log index").unwrap_or(0),
            )
        })?
    };
    let confirmation = finalized_external_event_confirmation(rpc, chain_id, &chosen, &intent);
    if let Some(stored) = stored {
        validate_durable_checkpoint_advancement(
            &stored.finalized_checkpoint,
            &confirmation.finalized_checkpoint,
        )
        .unwrap_or_else(|error| die(format!("external completion checkpoint: {error}")));
        if !same_hex_value(&stored.transaction_hash, &confirmation.transaction_hash)
            || !same_hex_value(&stored.block_hash, &confirmation.block_hash)
            || stored.block_number != confirmation.block_number
        {
            die("stored external completion receipt changed");
        }
    } else {
        let mut updated = intent;
        updated.external_completion = Some(confirmation.clone());
        journal.calls.insert(step.to_string(), updated);
        write_private_json_at(journal_path, journal);
        eprintln!(
            "[withdraw] {step}: adopted permissionless completion {} after exact finalized event/postcondition validation",
            confirmation.transaction_hash
        );
    }
    Some(confirmation)
}

/// Release gate for the fixture-backed full-withdrawal pipeline.
///
/// `build_channel_withdrawal` currently constructs a fresh three-block history beginning at
/// genesis.  It does not import the rollup's finalized state or the live pending deposit/channel
/// accumulators.  `pendingChainsPin()` only prevents those accumulators from changing between the
/// pin read and block inclusion; it cannot make an already-built proof commit to their values.
/// Running this flow on a shared production rollup can therefore deposit funds and post blocks
/// that the generated validity proof can never finalize.  Keep the deterministic Anvil E2E path,
/// but fail closed everywhere else until withdrawal blocks are built by the live producer.
pub(crate) fn full_withdrawal_release_gate(chain_id: u64) -> Result<(), &'static str> {
    if chain_id == DEVNET_CHAIN_ID {
        Ok(())
    } else {
        Err(
            "production full withdrawal is disabled: the current withdrawal builder starts from \
             a fresh genesis history and does not import the live finalized state or pending \
             deposit/channel accumulators; pendingChainsPin only detects movement after its read \
             and cannot bind the prebuilt proof to those accumulators",
        )
    }
}

pub(crate) fn publish_blob_transaction(rpc: &str, raw_transaction: &str, expected_hash: &str) {
    if rpc_knows_transaction(rpc, expected_hash) {
        eprintln!(
            "[withdraw] signed blob transaction {expected_hash} is already known; reconciling"
        );
        return;
    }
    // On stdin, not argv: a blob transaction is far over Linux's 131,071-byte argument limit.
    let published =
        match intmax3_zkp::l1_raw_transaction::send_raw_transaction(rpc, raw_transaction) {
            Ok(published) => published,
            Err(error) => {
                // The RPC may have accepted the transaction but disconnected before answering.
                // Adopt it only when an independent hash lookup sees the exact signed hash.
                if rpc_knows_transaction(rpc, expected_hash) {
                    return;
                }
                die(format!("publish blob transaction: {error}"));
            }
        };
    if !same_hex_value(&published, expected_hash) {
        die(format!(
            "RPC published blob transaction {published}, but signed transaction hash is {expected_hash}"
        ));
    }
}

pub(crate) fn try_blob_receipt(rpc: &str, tx_hash: &str) -> Option<serde_json::Value> {
    let output = Command::new("cast")
        .args(["receipt", tx_hash, "--json", "--async", "--rpc-url", rpc])
        .output()
        .unwrap_or_else(|error| die(format!("cast receipt failed to start: {error}")));
    if !output.status.success() || output.stdout.is_empty() {
        return None;
    }
    serde_json::from_slice::<serde_json::Value>(&output.stdout)
        .ok()
        .filter(|value| !value.is_null())
}

pub(crate) fn receipt_quantity(receipt: &serde_json::Value, field: &str) -> u64 {
    let value = &receipt[field];
    if let Some(raw) = value.as_str() {
        parse_u64_quantity(raw, field)
    } else {
        value
            .as_u64()
            .unwrap_or_else(|| die(format!("blob-post receipt has no numeric {field}")))
    }
}

pub(crate) fn wait_for_finalized_blob_submission(
    rpc: &str,
    chain_id: u64,
    tx_hash: &str,
    rollup: &str,
    submitter: &str,
    proof_hash: &str,
    proof_length: u32,
    state_root: &str,
) -> (
    String,
    String,
    u64,
    intmax3_zkp::l1_finality::L1FinalizedCheckpoint,
) {
    let timeout_secs = l1_finality_timeout_secs();
    let started = std::time::Instant::now();
    loop {
        if let Some(receipt) = try_blob_receipt(rpc, tx_hash) {
            let receipt_hash = receipt["transactionHash"]
                .as_str()
                .unwrap_or_else(|| die("blob-post receipt has no transactionHash"));
            if !same_hex_value(receipt_hash, tx_hash) {
                die("blob-post receipt hash differs from the signed transaction hash");
            }
            let from = receipt["from"]
                .as_str()
                .unwrap_or_else(|| die("blob-post receipt has no from"));
            let to = receipt["to"]
                .as_str()
                .unwrap_or_else(|| die("blob-post receipt has no to"));
            if !same_hex_value(from, submitter) || !same_hex_value(to, rollup) {
                die("blob-post receipt sender/target differs from the signed transaction");
            }
            let block_hash_text = receipt["blockHash"]
                .as_str()
                .unwrap_or_else(|| die("blob-post receipt has no blockHash"));
            let block_hash = block_hash_text
                .parse::<Bytes32>()
                .unwrap_or_else(|error| die(format!("parse blob-post block hash: {error}")));
            let block_number = receipt_quantity(&receipt, "blockNumber");
            let durable_before = read_durable_l1_checkpoint(rpc, chain_id);
            if let Some(durable_after) = finalized_receipt_checkpoint(
                rpc,
                chain_id,
                tx_hash,
                &receipt,
                block_number,
                block_hash,
                &durable_before,
                "blob-post",
            ) {
                let submission_id = submitted_id_from_receipt(
                    &receipt,
                    rollup,
                    submitter,
                    proof_hash,
                    proof_length,
                    state_root,
                )
                .unwrap_or_else(|error| die(format!("validate Submitted event: {error}")));
                return (
                    submission_id,
                    block_hash_text.to_string(),
                    block_number,
                    durable_after,
                );
            }
        }
        if started.elapsed().as_secs() >= timeout_secs {
            die(format!(
                "blob transaction {tx_hash} is not covered by a canonical durable head after \
                 {timeout_secs}s; its signed raw transaction is safely persisted, so retry the \
                 exact lifecycle after L1 finality advances"
            ));
        }
        std::thread::sleep(std::time::Duration::from_secs(6));
    }
}

/// Post one block (index `i` into `lifecycle.blocks`) as its own blob submission round.  Returns
/// the finalized event-derived submission id and the compact sidecars for this exact transaction.
pub(crate) fn post_block_round(
    rollup: &str,
    lc: &serde_json::Value,
    i: usize,
    signer: &L1Signer,
    rpc: &str,
    proof_da_path: &str,
    proof_payload: &[u8],
    proof_hash: &str,
    proof_length: u32,
    journal_path: &Path,
    journal: &mut ProofDaPostJournal,
    guarded: bool,
) -> (String, String) {
    let block = &lc["blocks"][i];
    let channel_id = block["channel_id"]
        .as_u64()
        .unwrap_or_else(|| die("block channel_id"));
    let timestamp = block["timestamp"]
        .as_u64()
        .unwrap_or_else(|| die("block timestamp"));
    let tx_tree_root = block["tx_tree_root"]
        .as_str()
        .unwrap_or_else(|| die("block tx_tree_root"));
    let key_ids = json_num_array(&block["key_ids"]);
    let sub_block = format!("[({channel_id},{timestamp},{tx_tree_root},{key_ids})]");
    // Immunefi #104962: a sub-block that names a signer is posted with the digest of the head
    // its members signed, through the heads endpoint, on every chain: the endpoints without
    // digests refuse it, and its validity proof was built for the sealed chain value. Only a
    // sub-block that names no signer may still take the devnet-only unguarded endpoint.
    let head_digest = lifecycle_block_head_digest(block, &key_ids, i);
    let guarded = guarded || head_digest != ZERO_HEAD_DIGEST;
    let state_root = lc["final_state_root"]
        .as_str()
        .unwrap_or_else(|| die("final_state_root"));
    // M-5 (audit28-08-2026): pin the pending deposit/registration chains the witness was built
    // against. Both are LIVE CUMULATIVE and are folded into the last sub-block at POSTING time, so
    // any `deposit()` or `registerChannel()` landing in between would make the posted block commit
    // a chain the proof does not cover — `finalize` would then fail SILENTLY and block every
    // withdrawal until the ~12 h timeout. With the pin the race is a clean revert and we retry.
    let existing = journal.rounds.get(i).cloned();
    let (mut round, validated): (ProofDaPostRoundJournal, ValidatedBlobSidecars) = if let Some(
        round,
    ) = existing
    {
        if guarded != round.guarded_predecessor.is_some() {
            die(format!(
                "persisted proof-DA round {i} was signed for the other post endpoint"
            ));
        }
        let expected_calldata = blob_post_calldata(
            &sub_block,
            &head_digest,
            proof_hash,
            proof_length,
            state_root,
            &round.pending_chains_pin,
            round.guarded_predecessor.as_ref(),
        );
        if round.round_index != i || !same_hex_value(&round.calldata, &expected_calldata) {
            die(format!(
                "persisted proof-DA round {i} has different calldata"
            ));
        }
        let value = round.value_wei.unwrap_or_else(|| {
                die(format!(
                    "persisted proof-DA round {i} was signed for a rollup without the prepaid posting bond"
                ))
            });
        let decoded = decode_signed_blob_transaction(&round.raw_signed_transaction);
        let checked = validate_decoded_blob_transaction(
            &decoded,
            proof_payload,
            journal.chain_id,
            &journal.submitter,
            rollup,
            value,
            &round.calldata,
        )
        .unwrap_or_else(|error| die(format!("revalidate persisted proof-DA round {i}: {error}")));
        if !same_hex_value(&checked.transaction_hash, &round.transaction_hash)
            || checked.blob_versioned_hashes != round.blob_versioned_hashes
            || !same_hex_value(&checked.compact_sidecars, &round.compact_sidecars)
        {
            die(format!(
                "persisted proof-DA round {i} sidecar metadata was modified"
            ));
        }
        (round, checked)
    } else {
        if journal.rounds.len() != i {
            die("proof-DA round journal is not a contiguous 0,1,2 sequence");
        }
        let pending_pin = block["pending_chains_pin"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| {
                cast_call(rpc, rollup, "pendingChainsPin()(bytes32)", &[])
                    .trim()
                    .to_string()
            });
        // A guarded post extends exactly the head it was signed against. The previous round
        // is finalized before this one is signed, so the head read here is that round's.
        let guarded_predecessor = guarded.then(|| GuardedPredecessor {
            block_number: parse_u64_quantity(
                cast_call(rpc, rollup, "blockNumber()(uint64)", &[])
                    .split_whitespace()
                    .next()
                    .unwrap_or_default(),
                "rollup block number",
            ),
            block_hash_chain: cast_call(rpc, rollup, "blockHashChain()(bytes32)", &[])
                .trim()
                .to_string(),
        });
        // The previous round is finalized before this one is signed. Until this post mines, a
        // finalization or release can only lower what the bond needs (the surplus stays in
        // the bond); a truncation, the only way it can need more, also rewinds the head the
        // guarded post is bound to, so that post reverts instead of landing underfunded.
        let value = rollup_bond_top_up(rpc, rollup, &journal.submitter);
        let (raw_signed_transaction, calldata) = sign_blob_post(
            rollup,
            signer,
            rpc,
            &sub_block,
            &head_digest,
            proof_da_path,
            proof_hash,
            proof_length,
            state_root,
            &pending_pin,
            guarded_predecessor.as_ref(),
            value,
        );
        let decoded = decode_signed_blob_transaction(&raw_signed_transaction);
        let checked = validate_decoded_blob_transaction(
            &decoded,
            proof_payload,
            journal.chain_id,
            &journal.submitter,
            rollup,
            value,
            &calldata,
        )
        .unwrap_or_else(|error| die(format!("validate signed proof-DA round {i}: {error}")));
        let round = ProofDaPostRoundJournal {
            round_index: i,
            pending_chains_pin: pending_pin,
            calldata,
            raw_signed_transaction,
            transaction_hash: checked.transaction_hash.clone(),
            blob_versioned_hashes: checked.blob_versioned_hashes.clone(),
            compact_sidecars: checked.compact_sidecars.clone(),
            submission_id: None,
            receipt_block_hash: None,
            receipt_block_number: None,
            finalized_checkpoint: None,
            guarded_predecessor,
            value_wei: Some(value),
        };
        // Irreversible ordering: signed raw tx + sidecars hit durable storage first.  Only the
        // next line after this branch may publish it.
        journal.rounds.push(round.clone());
        write_private_json_at(journal_path, journal);
        (round, checked)
    };

    eprintln!(
        "[withdraw] postBlockAndSubmit round {i}: signed {} blob(s), tx {} (journaled before publish)…",
        validated.blob_versioned_hashes.len(),
        validated.transaction_hash
    );
    publish_blob_transaction(rpc, &round.raw_signed_transaction, &round.transaction_hash);
    let (submission_id, block_hash, block_number, finalized_checkpoint) =
        wait_for_finalized_blob_submission(
            rpc,
            journal.chain_id,
            &round.transaction_hash,
            rollup,
            &journal.submitter,
            proof_hash,
            proof_length,
            state_root,
        );
    if let Some(stored) = &round.submission_id {
        if !same_hex_value(stored, &submission_id)
            || round.receipt_block_hash.as_deref() != Some(block_hash.as_str())
            || round.receipt_block_number != Some(block_number)
        {
            die(format!(
                "proof-DA round {i} finalized receipt changed after persistence"
            ));
        }
        let stored_checkpoint = round.finalized_checkpoint.as_ref().unwrap_or_else(|| {
            die(format!(
                "proof-DA round {i} has a stored receipt without its finalized checkpoint"
            ))
        });
        // The durable head is expected to advance between runs.  Revalidate the old checkpoint
        // and exact receipt block, then accept the newer monotonically-covering checkpoint returned
        // above; byte-equality here used to make every otherwise healthy restart fail.
        revalidate_l1_checkpoint(rpc, stored_checkpoint);
        validate_durable_checkpoint_advancement(stored_checkpoint, &finalized_checkpoint)
            .unwrap_or_else(|error| {
                die(format!(
                    "proof-DA round {i} checkpoint progression: {error}"
                ))
            });
    } else {
        round.submission_id = Some(submission_id.clone());
        round.receipt_block_hash = Some(block_hash);
        round.receipt_block_number = Some(block_number);
        round.finalized_checkpoint = Some(finalized_checkpoint);
        journal.rounds[i] = round.clone();
        write_private_json_at(journal_path, journal);
    }
    (submission_id, round.compact_sidecars)
}
