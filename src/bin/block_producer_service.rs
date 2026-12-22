//! Long-lived JSON-lines adapter for the durable keyless block producer.

use std::io::{self, BufReader, BufWriter};

use clap::Parser;
use intmax3_zkp::{
    block_producer::ProductionDepositRequest,
    block_producer_service::{
        BlockProducerAnchor, BlockProducerCommand, BlockProducerReceipt, BlockProducerService,
        BlockProducerServiceError,
    },
    close_funding::CloseFundingPlan,
    common::{
        channel::{ChannelRecord, ChannelState},
        channel_id::ChannelId,
        salt::Salt,
    },
    ethereum_types::{address::Address, bytes32::Bytes32},
    live_balance_service::{
        LiveBalanceService, LiveBalanceServiceError, LiveInterChannelSendArtifact,
        PreparedExitKitProposal,
    },
    regev::RegevSecurityLevel,
    validity_prover_service::{
        CandidateSpanPolicy, L1FinalizationRpcConfig, ValidityCandidateReceipt,
        ValidityProverService, ValidityProverServiceError, ValidityProverStatus,
    },
    wallet_core::{
        ChannelSnapshot, InterChannelDebitPayload, InterChannelTransferDescriptor,
        LateRecipientBindingArtifact, MemberInfo,
    },
};
use serde::{Deserialize, Serialize};

const MAX_COMMAND_BYTES: usize = 128 * 1024 * 1024;
/// Startup L1 bindings retried after a finalized-head advance (5 s apart: about two minutes).
const STARTUP_BINDING_RETRIES: u32 = 24;

#[derive(Debug, Parser)]
#[command(name = "block-producer-service")]
#[command(about = "Durable keyless INTMAX block-producer JSONL service")]
struct Args {
    /// Versioned hash-chained producer journal.
    #[arg(long)]
    journal: std::path::PathBuf,

    /// Sorted validity-circuit arities, comma separated.
    #[arg(long, value_delimiter = ',', default_value = "2")]
    supported_user_counts: Vec<u32>,

    /// Durable validity checkpoint. When set, the four validity circuits are constructed once at
    /// startup and retained in this same process (the producer journal lock is never duplicated).
    #[arg(long)]
    validity_snapshot: Option<std::path::PathBuf>,

    /// Address committed into validity proof public inputs.
    #[arg(long, requires = "validity_snapshot")]
    validity_prover: Option<String>,

    /// Operator-owned L1 RPC used only for finalization receipt read-back.
    #[arg(long, requires = "validity_snapshot")]
    l1_rpc_url: Option<String>,

    /// Expected `eth_chainId`; a responsive endpoint on another network is rejected. Together
    /// with `--l1-rollup` it also pins the deployment every admitted channel head must name, with
    /// or without `--validity-snapshot`.
    #[arg(long, requires = "l1_rollup")]
    l1_chain_id: Option<u64>,

    /// Freshly deployed IntmaxRollup whose receipt/events/getters gate validity acknowledgement.
    #[arg(long, requires = "l1_chain_id")]
    l1_rollup: Option<String>,

    /// Keccak-256 of the exact IntmaxRollup runtime bytecode. Required out-of-band deployment
    /// identity; the daemon never learns its expected value from the RPC it is authenticating.
    #[arg(long, requires = "validity_snapshot")]
    l1_rollup_runtime_code_hash: Option<String>,

    /// Required depth only for the explicit chain-31337 unfinalized development escape.
    #[arg(long, default_value_t = 3, requires = "validity_snapshot")]
    l1_confirmations: u64,

    /// Permit `latest` when the local RPC cannot serve `finalized`. Valid only with chain id
    /// 31337.
    #[arg(long, default_value_t = false, requires = "validity_snapshot")]
    l1_allow_unfinalized_devnet: bool,

    /// Directory of per-channel durable live-balance snapshots. When set, the `live*` commands are
    /// available and this process is the SOLE base-state authority for those channels (the
    /// checkpoint handoff's wiring requirement): every base proof advance goes through the
    /// journaled `LiveBalanceService` here, never through ad-hoc CLI state.
    #[arg(long)]
    live_root: Option<std::path::PathBuf>,

    /// Where a new validity candidate ends: `signed-block` (default) ends it at the first pending
    /// block that applied a channel signature, so that block's root is the one L1 finalizes and
    /// the debit head's exit kit is attestable (hunt-2 T1-6); `journal-head` is the previous
    /// behaviour and reopens that case.
    #[arg(long, default_value = "signed-block", requires = "validity_snapshot")]
    validity_candidate_span: String,

    /// Prove Regev transitions at the fast TEST parameters instead of Production. E2E-harness
    /// escape hatch; NEVER a per-request choice — a wire request cannot downgrade proving.
    #[arg(long, default_value_t = false)]
    regev_test_proofs: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SuccessResponse {
    ok: bool,
    result: serde_json::Value,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(
    tag = "command",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum ValidityCommand {
    ValidityStatus,
    ProveValidity {
        request_id: String,
    },
    ValidityArtifact,
    ValidityPostingArtifact,
    ValidityFinalizeArtifact,
    AcknowledgeValidity {
        request_id: String,
        candidate_id: Bytes32,
        transaction_hash: Bytes32,
    },
}

/// Live-balance base-state commands. Each channel's durable snapshot lives under `--live-root`;
/// the resident `LiveBalanceService` for a channel is opened once and retained, exactly like the
/// Wire shape of a prepared exit-kit proposal. The debit variant names the request id of the
/// producer block to stage; the daemon composes the staged receipt itself so no caller can name
/// an arbitrary journal anchor.
#[derive(Clone, Debug, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum LiveExitKitProposal {
    TokenRegister {
        successor: ChannelState,
    },
    L1DepositImport {
        record: ChannelRecord,
        members: Vec<MemberInfo>,
        import_state: ChannelState,
    },
    InterChannelDebit {
        request_id: String,
        proposed_state: ChannelState,
        debit_payload: InterChannelDebitPayload,
        descriptor: InterChannelTransferDescriptor,
    },
}

/// producer journal. `RegevSecurityLevel` is DELIBERATELY absent from every request shape: proving
/// strength is fixed at startup (`--regev-test-proofs`), so a wire request can never downgrade it.
#[derive(Clone, Debug, Deserialize)]
#[serde(
    tag = "command",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum LiveCommand {
    LiveStatus {
        channel_id: ChannelId,
    },
    LiveInit {
        channel_id: ChannelId,
    },
    LivePrepareDepositRecipient {
        channel_id: ChannelId,
    },
    LiveReceiveConfiguredDeposit {
        channel_id: ChannelId,
        producer_receipt: BlockProducerReceipt,
        deposit: ProductionDepositRequest,
    },
    /// Put the live balance on an EXISTING base account instead of minting a second one.
    ///
    /// `liveInit` generates a fresh random account salt, which is right only when this service is
    /// the channel's first mover. When `setup-backing` already created and proved the base account
    /// (it derives its salt deterministically and records it in `channel_backing.json`), a fresh
    /// account is a DIFFERENT account: the same deposit folded into it yields a different settle
    /// chain, so the signed snapshot can never be bound and the channel is unusable. There is one
    /// account per channel; this names it.
    LiveInitWithAccountSalt {
        channel_id: ChannelId,
        account_salt: Salt,
    },
    /// Adopt a deposit made to a recipient this service did NOT configure: the one `setup-backing`
    /// derived from its own salt before any live balance existed. Without it, a channel whose
    /// genesis is already funded can never be bound — `liveInit` starts at an empty proof while
    /// the signed snapshot already carries the backing deposit's settle chain, so
    /// `bind_signed_snapshot` rejects the pair for ever.
    ///
    /// SECURITY: the caller supplies the salt but cannot mis-credit with it. The salt must
    /// reproduce the deposit's ON-CHAIN recipient (`receive_deposit_unbound` recomputes
    /// `calculate_recipient_from_user_id` and rejects a mismatch), and the deposit itself is
    /// authenticated against the producer journal's L1 leaf, not against anything the caller says.
    LiveReceiveBackingDeposit {
        channel_id: ChannelId,
        producer_receipt: BlockProducerReceipt,
        deposit: ProductionDepositRequest,
        deposit_salt: Salt,
    },
    LiveBindSnapshot {
        channel_id: ChannelId,
        signed_snapshot: serde_json::Value,
    },
    LiveSettleInterChannel {
        channel_id: ChannelId,
        producer_receipt: BlockProducerReceipt,
        signed_state: serde_json::Value,
        debit_payload: serde_json::Value,
        descriptor: InterChannelTransferDescriptor,
    },
    LiveSendArtifact {
        channel_id: ChannelId,
        producer_request_id: String,
    },
    LiveBackingArtifact {
        channel_id: ChannelId,
    },
    /// Prove the signer-independent exit kit of a PROPOSED asset/composition-moving successor
    /// before any member signs it. A debit proposal first stages the producer block the real
    /// N-of-N must later reproduce; the staged block freezes every other producer mutation until
    /// it is committed by `postInterChannel` or abandoned.
    LivePrepareExitKit {
        channel_id: ChannelId,
        proposal: serde_json::Value,
    },
    /// Drop a staged debit exit-kit block whose transition will not be signed.
    LiveAbandonPreparedExitKit {
        channel_id: ChannelId,
        request_id: String,
    },
    LiveBaseHead {
        channel_id: ChannelId,
    },
    LivePrepareCloseFunding {
        channel_id: ChannelId,
        chain_id: u64,
        rollup: String,
        manager: String,
    },
    LiveSettleCloseFunding {
        channel_id: ChannelId,
        producer_receipt: BlockProducerReceipt,
        signed_state: serde_json::Value,
        plan: CloseFundingPlan,
    },
    LiveCloseFundingPayoutArtifacts {
        channel_id: ChannelId,
        producer_request_id: String,
        withdrawal_prover: String,
    },
    /// Prove + wrap the L1 payout artifacts for a SETTLED burn. Read-only on live state; the
    /// heavy MLE wrap runs in this resident process so the circuits stay warm. With the resident
    /// validity prover configured (public chain) the proof is anchored at an L1-finalizable root;
    /// see [`burn_payout_anchor_plan`].
    LiveBurnPayoutArtifacts {
        channel_id: ChannelId,
        producer_request_id: String,
        descriptor: InterChannelTransferDescriptor,
        withdrawal_prover: String,
    },
    LiveReceiveInterChannel {
        channel_id: ChannelId,
        producer_receipt: BlockProducerReceipt,
        debit_payload: serde_json::Value,
        descriptor: InterChannelTransferDescriptor,
        source_artifact: serde_json::Value,
        fund_import_state: serde_json::Value,
        destination_snapshot: serde_json::Value,
    },
    /// Post-close late lanes (Immunefi #104912, #104915: there is no late cursor). The candidate
    /// starts of every late claim of one close: the Balance commitment of each generation this
    /// service holds whose settled-tx chain is the Manager's `finalizedSettledTxChain()`.
    /// Read-only. The caller asks `materializer.isLateClaimStart(channel, commitment)` for each
    /// and uses one that L1 admits.
    LiveLateClaimStarts {
        channel_id: ChannelId,
        finalized_settled_tx_chain: Bytes32,
    },
    /// The proof that makes one of those generations a late-claim start when L1 admits none yet:
    /// this service's own CloseAssetBacking proof of the closed head, as the exact compact bytes
    /// of `materializer.attestSignedHeadBacking(manager, compactProof)`. Read-only on live state.
    /// `closed_head` is the channel state the close finalized; omit it when the channel closed
    /// on this service's signed head.
    LiveLateClaimStartBacking {
        channel_id: ChannelId,
        finalized_settled_tx_chain: Bytes32,
        finalized_token_funds_digest: Bytes32,
        #[serde(default)]
        start_commitment: Option<Bytes32>,
        #[serde(default)]
        closed_head: Option<serde_json::Value>,
    },
    /// Post-close refund lane of an L1 deposit no signed state imported (`claimLateDeposit`).
    /// Read-only on live state: it selects, and never advances, the Balance generation of the
    /// closed head whose commitment is `start_commitment` (a `liveLateClaimStarts` entry for
    /// which `isLateClaimStart` is true at a finalized L1 block). Every stranded deposit of the
    /// close is prepared from that same start, in any order or concurrently. `request` /
    /// `deposit_salt` may be omitted when the start is the pre-receive generation retained by
    /// `receive_deposit_unbound`, which carries them. Returns the `PreparedLateDeposit`
    /// (statement, compact proof, MLE JSON) plus which source was used.
    LivePrepareLateDeposit {
        channel_id: ChannelId,
        close_intent_digest: Bytes32,
        final_balance_state_h1: Bytes32,
        finalized_settled_tx_chain: Bytes32,
        start_commitment: Bytes32,
        #[serde(default)]
        request: Option<ProductionDepositRequest>,
        #[serde(default)]
        deposit_salt: Option<intmax3_zkp::common::salt::Salt>,
    },
    /// Post-close lane of an inter-channel payment no signed state of this channel imported
    /// (`claimLateIncoming`). Read-only on live state, from the same start as every other late
    /// claim of the close (`start_commitment`, see `LivePrepareLateDeposit`). `descriptor` and
    /// `source_artifact` are the sender's, exactly as for `liveReceiveInterChannel`.
    ///
    /// `recipient_binding` is the payee wallet's `LateRecipientBindingArtifact`
    /// (`channel_member late-incoming-binding`): the recipient-binding proof and, when the payee
    /// has no slot in the closed head (Immunefi #105082), the proof of the N-of-N signed head it
    /// joined on. Which of the two the claim uses is read from the binding proof's H1, compared
    /// with `final_balance_state_h1`. `registered_member_set_commitment` is
    /// `rollup.channelMemberSetCommitment(channelId)` as the caller read it from L1; it is
    /// required for a signed-head claim and a signed head of any other member set is refused.
    /// Returns the `PreparedLateIncoming` (statement, signed-head member set if any, compact
    /// proof, MLE JSON).
    LivePrepareLateIncoming {
        channel_id: ChannelId,
        close_intent_digest: Bytes32,
        final_balance_state_h1: Bytes32,
        finalized_settled_tx_chain: Bytes32,
        start_commitment: Bytes32,
        descriptor: InterChannelTransferDescriptor,
        source_artifact: serde_json::Value,
        recipient_binding: serde_json::Value,
        #[serde(default)]
        registered_member_set_commitment: Option<Bytes32>,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum ServiceCommand {
    Validity(ValidityCommand),
    Live(LiveCommand),
    Producer(BlockProducerCommand),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ErrorResponse<'a> {
    ok: bool,
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ErrorBody<'a> {
    code: &'a str,
    message: String,
}

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLarge,
}

/// Materialize a live-command payload that traveled as `serde_json::Value`. The daemon accepts
/// these payloads as `Value` and deserializes them HERE, with `serde_json::from_value`, because an
/// internally-tagged enum buffers its fields through serde's `Content` tree — whose map-key
/// deserializer rejects the `u8` token positions of the sparse `encBalances`/`pendingAdds` rows a
/// `ChannelState` carries. `from_value` uses serde_json's own key coercion instead. The `u8` keys
/// themselves are unchanged: the on-disk live snapshot round-trips the same rows through bincode,
/// which has no `deserialize_any` to lean on.
fn live_payload<T: serde::de::DeserializeOwned>(
    what: &'static str,
    value: serde_json::Value,
) -> Result<T, LiveBalanceServiceError> {
    serde_json::from_value(value)
        .map_err(|e| LiveBalanceServiceError::InvalidRequest(format!("invalid {what}: {e}")))
}

fn main() {
    let args = Args::parse();
    let mut service = match BlockProducerService::open(&args.journal, &args.supported_user_counts) {
        Ok(service) => service,
        Err(error) => {
            eprintln!("block-producer startup failed [{}]: {error}", error.code());
            std::process::exit(1);
        }
    };
    let (mut validity, l1) = match configure_validity(&args, &service) {
        Ok(configured) => configured,
        Err(error) => {
            eprintln!("validity-prover startup failed [{}]: {error}", error.code());
            std::process::exit(1);
        }
    };
    // SECURITY (hunt-2 T1-7): pin the deployment this producer serves, so no channel head that
    // names another Rollup or chain enters the journal (`BlockProducerService::pin_deployment`).
    // The two flags do not depend on --validity-snapshot: a producer that journals heads before
    // its validity prover is configured must already refuse a head of another deployment, or a
    // later pinned restart would find a journal it cannot adopt.
    match (args.l1_chain_id, args.l1_rollup.as_deref()) {
        (Some(chain_id), Some(rollup)) => {
            let rollup = match rollup.parse::<Address>() {
                Ok(rollup) => rollup,
                Err(error) => {
                    eprintln!(
                        "block-producer startup failed [invalid_configuration]: parse --l1-rollup: {error}"
                    );
                    std::process::exit(1);
                }
            };
            let deployment = intmax3_zkp::common::channel::deployment_digest(chain_id, rollup);
            if let Err(error) = service.pin_deployment(deployment) {
                eprintln!("block-producer startup failed [{}]: {error}", error.code());
                std::process::exit(1);
            }
        }
        _ => eprintln!(
            "[block-producer] no --l1-chain-id/--l1-rollup: this process does not check channel \
             heads against a deployment digest (hunt-2 T1-7). Pass both flags on every \
             producer that serves a Rollup."
        ),
    }
    let mut live = args.live_root.as_ref().map(|root| LiveState {
        root: root.clone(),
        level: if args.regev_test_proofs {
            RegevSecurityLevel::Test
        } else {
            RegevSecurityLevel::Production
        },
        services: std::collections::HashMap::new(),
    });

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());
    loop {
        match read_bounded_line(&mut reader) {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::TooLarge) => {
                write_error(
                    &mut writer,
                    "request_too_large",
                    format!("JSON command exceeds {MAX_COMMAND_BYTES} bytes"),
                );
            }
            Ok(BoundedLine::Line(line)) => {
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let command = match serde_json::from_slice::<ServiceCommand>(&line) {
                    Ok(command) => command,
                    Err(error) => {
                        write_error(&mut writer, "invalid_json", error.to_string());
                        continue;
                    }
                };
                match execute_command(
                    command,
                    &mut service,
                    validity.as_mut(),
                    l1.as_ref(),
                    live.as_mut(),
                ) {
                    Ok(result) => {
                        let response = SuccessResponse { ok: true, result };
                        write_json_line(&mut writer, &response);
                    }
                    Err((code, message)) => write_error(&mut writer, code, message),
                }
            }
            Err(error) => {
                eprintln!("block-producer stdin failed: {error}");
                std::process::exit(1);
            }
        }
    }
}

fn configure_validity(
    args: &Args,
    producer: &BlockProducerService,
) -> Result<
    (
        Option<ValidityProverService>,
        Option<L1FinalizationRpcConfig>,
    ),
    ValidityProverServiceError,
> {
    let Some(snapshot) = args.validity_snapshot.as_ref() else {
        return Ok((None, None));
    };
    let prover = args
        .validity_prover
        .as_deref()
        .ok_or_else(|| {
            ValidityProverServiceError::InvalidConfiguration(
                "--validity-prover is required with --validity-snapshot".into(),
            )
        })?
        .parse::<Address>()
        .map_err(|e| {
            ValidityProverServiceError::InvalidConfiguration(format!(
                "parse --validity-prover: {e}"
            ))
        })?;
    let rollup = args
        .l1_rollup
        .as_deref()
        .ok_or_else(|| {
            ValidityProverServiceError::InvalidConfiguration(
                "--l1-rollup is required with --validity-snapshot".into(),
            )
        })?
        .parse::<Address>()
        .map_err(|e| {
            ValidityProverServiceError::InvalidConfiguration(format!("parse --l1-rollup: {e}"))
        })?;
    let expected_rollup_runtime_code_hash = args
        .l1_rollup_runtime_code_hash
        .as_deref()
        .ok_or_else(|| {
            ValidityProverServiceError::InvalidConfiguration(
                "--l1-rollup-runtime-code-hash is required with --validity-snapshot".into(),
            )
        })?
        .parse::<Bytes32>()
        .map_err(|e| {
            ValidityProverServiceError::InvalidConfiguration(format!(
                "parse --l1-rollup-runtime-code-hash: {e}"
            ))
        })?;
    let l1 = L1FinalizationRpcConfig {
        rpc_url: args.l1_rpc_url.clone().ok_or_else(|| {
            ValidityProverServiceError::InvalidConfiguration(
                "--l1-rpc-url is required with --validity-snapshot".into(),
            )
        })?,
        expected_chain_id: args.l1_chain_id.ok_or_else(|| {
            ValidityProverServiceError::InvalidConfiguration(
                "--l1-chain-id is required with --validity-snapshot".into(),
            )
        })?,
        rollup,
        expected_rollup_runtime_code_hash,
        minimum_confirmations: args.l1_confirmations,
        allow_unfinalized_devnet: args.l1_allow_unfinalized_devnet,
    };
    l1.validate()?;
    let mut service = if snapshot.exists() {
        ValidityProverService::open(snapshot, &args.supported_user_counts, prover, producer)?
    } else {
        ValidityProverService::initialize(snapshot, &args.supported_user_counts, prover, producer)?
    };
    service.set_candidate_span_policy(match args.validity_candidate_span.as_str() {
        "signed-block" => CandidateSpanPolicy::EndAtSignedBlock,
        "journal-head" => CandidateSpanPolicy::JournalHead,
        other => {
            return Err(ValidityProverServiceError::InvalidConfiguration(format!(
                "--validity-candidate-span must be signed-block or journal-head, got {other:?}"
            )));
        }
    });
    // The binding reads the rollup at one finalized block. A read that straddles an advance of
    // the RPC's finalized head is refused as transient; bind again at the new head.
    let mut attempts = 0u32;
    loop {
        match service.bind_or_revalidate_l1_authority(&l1) {
            Err(error)
                if attempts < STARTUP_BINDING_RETRIES
                    && error
                        .to_string()
                        .contains(intmax3_zkp::validity_prover_service::STABLE_HEAD_RETRY) =>
            {
                attempts += 1;
                eprintln!(
                    "[validity] {error}; binding again ({attempts}/{STARTUP_BINDING_RETRIES})"
                );
                std::thread::sleep(std::time::Duration::from_secs(5));
            }
            result => break result?,
        }
    }
    Ok((Some(service), Some(l1)))
}

struct LiveState {
    root: std::path::PathBuf,
    level: RegevSecurityLevel,
    services: std::collections::HashMap<u64, LiveBalanceService>,
}

impl LiveState {
    fn snapshot_path(&self, channel_id: ChannelId) -> std::path::PathBuf {
        self.root
            .join(format!("channel-{}", channel_id.as_u64()))
            .join("balance.snapshot")
    }

    /// The producer states the exit kits of every channel under the live root are anchored at
    /// (`LiveBalanceService::exit_kit_anchor_commitments`). A channel whose snapshot cannot be
    /// opened is reported and skipped: it can serve no live command either, and one damaged
    /// channel must not stop validity proving for every other channel.
    fn exit_kit_anchors(&mut self, producer: &BlockProducerService) -> Vec<Bytes32> {
        let mut anchors = Vec::new();
        let Ok(directory) = std::fs::read_dir(&self.root) else {
            return anchors;
        };
        for entry in directory.flatten() {
            let Some(channel_id) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_prefix("channel-"))
                .and_then(|id| id.parse::<u64>().ok())
                .and_then(|id| ChannelId::new(id).ok())
            else {
                continue;
            };
            if !self.snapshot_path(channel_id).exists() {
                continue;
            }
            match self
                .service(channel_id, producer)
                .and_then(|service| service.exit_kit_anchor_commitments(producer))
            {
                Ok(found) => anchors.extend(found),
                Err(error) => eprintln!(
                    "[validity] channel {}: exit-kit anchor unavailable, its head may not end a \
                     candidate: {error}",
                    channel_id.as_u64()
                ),
            }
        }
        anchors
    }

    /// Resolve the resident service for `channel_id`, opening the durable snapshot on first use.
    /// `open` reconciles against the producer journal, so a crash-recovered daemon converges to
    /// the same head the producer admitted.
    fn service(
        &mut self,
        channel_id: ChannelId,
        producer: &BlockProducerService,
    ) -> Result<&mut LiveBalanceService, LiveBalanceServiceError> {
        use std::collections::hash_map::Entry;
        match self.services.entry(channel_id.as_u64()) {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(entry) => {
                let path = self
                    .root
                    .join(format!("channel-{}", channel_id.as_u64()))
                    .join("balance.snapshot");
                let service = LiveBalanceService::open(&path, producer)?;
                Ok(entry.insert(service))
            }
        }
    }
}

fn execute_live_command(
    command: LiveCommand,
    live: &mut LiveState,
    producer: &mut BlockProducerService,
) -> Result<serde_json::Value, LiveBalanceServiceError> {
    let to_value = |v: Result<serde_json::Value, serde_json::Error>| {
        v.map_err(|e| LiveBalanceServiceError::Snapshot(format!("serialize live response: {e}")))
    };
    match command {
        LiveCommand::LiveStatus { channel_id } => {
            let status = live.service(channel_id, producer)?.status()?;
            to_value(serde_json::to_value(status))
        }
        LiveCommand::LiveInit { channel_id } => {
            let path = live.snapshot_path(channel_id);
            if path.exists() {
                // Idempotent restart: an existing snapshot is opened, its configured recipient
                // returned. Never re-randomize salts for a channel that already has state.
                let service = live.service(channel_id, producer)?;
                let recipient = service.configured_deposit_recipient()?.ok_or_else(|| {
                    LiveBalanceServiceError::InvalidRequest(
                        "live balance exists but has no configured deposit recipient; use                          livePrepareDepositRecipient"
                            .into(),
                    )
                })?;
                return to_value(Ok(serde_json::json!({
                    "channelId": channel_id,
                    "depositRecipient": recipient,
                })));
            }
            let (service, init) = LiveBalanceService::initialize_production(&path, channel_id)?;
            live.services.insert(channel_id.as_u64(), service);
            to_value(serde_json::to_value(init))
        }
        LiveCommand::LivePrepareDepositRecipient { channel_id } => {
            let recipient = live
                .service(channel_id, producer)?
                .prepare_deposit_recipient()?;
            to_value(serde_json::to_value(recipient))
        }
        LiveCommand::LiveReceiveConfiguredDeposit {
            channel_id,
            producer_receipt,
            deposit,
        } => {
            let receipt = live
                .service(channel_id, producer)?
                .receive_configured_deposit_unbound(producer, &producer_receipt, &deposit)?;
            to_value(serde_json::to_value(receipt))
        }
        LiveCommand::LiveInitWithAccountSalt {
            channel_id,
            account_salt,
        } => {
            let path = live.snapshot_path(channel_id);
            if path.exists() {
                // Idempotent restart: never re-randomize or re-salt a channel that already has
                // state; report what is there.
                let status = live.service(channel_id, producer)?.status()?;
                return to_value(serde_json::to_value(status));
            }
            let service = LiveBalanceService::initialize(&path, channel_id, account_salt)?;
            let status = service.status()?;
            live.services.insert(channel_id.as_u64(), service);
            to_value(serde_json::to_value(status))
        }
        LiveCommand::LiveReceiveBackingDeposit {
            channel_id,
            producer_receipt,
            deposit,
            deposit_salt,
        } => {
            let receipt = live.service(channel_id, producer)?.receive_deposit_unbound(
                producer,
                &producer_receipt,
                &deposit,
                deposit_salt,
            )?;
            to_value(serde_json::to_value(receipt))
        }
        LiveCommand::LiveBindSnapshot {
            channel_id,
            signed_snapshot,
        } => {
            let signed_snapshot: ChannelSnapshot =
                live_payload("bind snapshot", signed_snapshot)?;
            let service = live.service(channel_id, producer)?;
            service.bind_signed_snapshot(producer, &signed_snapshot)?;
            let status = service.status()?;
            to_value(serde_json::to_value(status))
        }
        LiveCommand::LiveSettleInterChannel {
            channel_id,
            producer_receipt,
            signed_state,
            debit_payload,
            descriptor,
        } => {
            let signed_state: ChannelState = live_payload("settle signed state", signed_state)?;
            let debit_payload: InterChannelDebitPayload =
                live_payload("settle debit payload", debit_payload)?;
            let receipt = live.service(channel_id, producer)?.settle_inter_channel(
                producer,
                &producer_receipt,
                &signed_state,
                &debit_payload,
                &descriptor,
            )?;
            to_value(serde_json::to_value(receipt))
        }
        LiveCommand::LiveSendArtifact {
            channel_id,
            producer_request_id,
        } => {
            let artifact = live
                .service(channel_id, producer)?
                .inter_channel_send_artifact(&producer_request_id)?;
            to_value(serde_json::to_value(artifact))
        }
        LiveCommand::LiveBackingArtifact { channel_id } => {
            let artifact = live
                .service(channel_id, producer)?
                .channel_backing_artifact()?;
            to_value(serde_json::to_value(artifact))
        }
        LiveCommand::LivePrepareExitKit {
            channel_id,
            proposal,
        } => {
            // Dispatch the proposal MANUALLY on its `kind`, deserializing each field on its own.
            // `from_value` coerces the sparse `encBalances`/`pendingAdds` u8 keys for a plain
            // struct like `ChannelState`, but NOT when the value is an internally-tagged enum:
            // serde buffers a tagged enum through its `Content` tree first (whether from a string
            // or a `Value`), and that buffer's map keys are strings, so `LiveExitKitProposal`'s
            // own `kind` tag reintroduces exactly the `invalid type: string "0", expected u8`
            // failure the Value boundary was meant to remove. Reading the tag by hand keeps every
            // heavy field on the plain-struct `from_value` path.
            let kind = proposal.get("kind").and_then(|k| k.as_str()).ok_or_else(|| {
                LiveBalanceServiceError::InvalidRequest("exit-kit proposal has no kind".into())
            })?;
            let field = |name: &'static str| -> Result<serde_json::Value, LiveBalanceServiceError> {
                proposal.get(name).cloned().ok_or_else(|| {
                    LiveBalanceServiceError::InvalidRequest(format!(
                        "exit-kit proposal ({kind}) is missing {name}"
                    ))
                })
            };
            let proposal: LiveExitKitProposal = match kind {
                "tokenRegister" => LiveExitKitProposal::TokenRegister {
                    successor: live_payload("exit-kit successor", field("successor")?)?,
                },
                "l1DepositImport" => LiveExitKitProposal::L1DepositImport {
                    record: live_payload("exit-kit record", field("record")?)?,
                    members: live_payload("exit-kit members", field("members")?)?,
                    // The ONE signed head of the import; a `fundImportState` is never proposed
                    // (2026-10-15 review: the fund-import leg is not a signed head).
                    import_state: live_payload(
                        "exit-kit deposit import state",
                        field("importState")?,
                    )?,
                },
                "interChannelDebit" => LiveExitKitProposal::InterChannelDebit {
                    request_id: live_payload("exit-kit request id", field("requestId")?)?,
                    proposed_state: live_payload("exit-kit proposed state", field("proposedState")?)?,
                    debit_payload: live_payload("exit-kit debit payload", field("debitPayload")?)?,
                    descriptor: live_payload("exit-kit descriptor", field("descriptor")?)?,
                },
                other => {
                    return Err(LiveBalanceServiceError::InvalidRequest(format!(
                        "unknown exit-kit proposal kind {other:?}"
                    )));
                }
            };
            let (proposal, staged_request) = match proposal {
                LiveExitKitProposal::TokenRegister { successor } => {
                    (PreparedExitKitProposal::TokenRegister { successor }, None)
                }
                LiveExitKitProposal::L1DepositImport {
                    record,
                    members,
                    import_state,
                } => (
                    PreparedExitKitProposal::L1DepositImport {
                        record,
                        members,
                        import_state,
                    },
                    None,
                ),
                LiveExitKitProposal::InterChannelDebit {
                    request_id,
                    proposed_state,
                    debit_payload,
                    descriptor,
                } => {
                    let producer_receipt = producer.prepare_inter_channel_exit_kit(
                        request_id.clone(),
                        proposed_state.clone(),
                        debit_payload.clone(),
                        descriptor.clone(),
                    )?;
                    (
                        PreparedExitKitProposal::InterChannelDebit {
                            producer_receipt,
                            proposed_state,
                            debit_payload,
                            descriptor,
                        },
                        Some(request_id),
                    )
                }
            };
            let prepared = live
                .service(channel_id, producer)?
                .prepare_exit_kit(producer, &proposal);
            let artifact = match prepared {
                Ok(artifact) => artifact,
                Err(error) => {
                    // A staged block that will never receive its exit kit must not keep the
                    // producer frozen; the signer never saw a kit for it.
                    if let Some(request_id) = staged_request {
                        let _ = producer.abandon_prepared_inter_channel_exit_kit(&request_id);
                    }
                    return Err(error);
                }
            };
            to_value(serde_json::to_value(artifact))
        }
        LiveCommand::LiveAbandonPreparedExitKit {
            channel_id,
            request_id,
        } => {
            producer.abandon_prepared_inter_channel_exit_kit(&request_id)?;
            let status = live.service(channel_id, producer)?.status()?;
            to_value(serde_json::to_value(status))
        }
        LiveCommand::LiveBaseHead { channel_id } => {
            let head = live.service(channel_id, producer)?.base_head_artifact()?;
            to_value(serde_json::to_value(head))
        }
        LiveCommand::LivePrepareCloseFunding { .. }
        | LiveCommand::LiveSettleCloseFunding { .. }
        | LiveCommand::LiveCloseFundingPayoutArtifacts { .. } => {
            Err(LiveBalanceServiceError::InvalidRequest(
                "cooperative terminal-child close funding is retired; close the existing N-of-N signed head with its signer-independent exit kit"
                    .into(),
            ))
        }
        LiveCommand::LiveBurnPayoutArtifacts {
            channel_id,
            producer_request_id,
            descriptor,
            withdrawal_prover,
        } => {
            let prover = withdrawal_prover.parse::<Address>().map_err(|e| {
                LiveBalanceServiceError::InvalidRequest(format!("parse withdrawal_prover: {e}"))
            })?;
            let artifacts = live.service(channel_id, producer)?.burn_payout_artifacts(
                producer,
                &producer_request_id,
                &descriptor,
                prover,
            )?;
            to_value(serde_json::to_value(artifacts))
        }
        LiveCommand::LiveReceiveInterChannel {
            channel_id,
            producer_receipt,
            debit_payload,
            descriptor,
            source_artifact,
            fund_import_state,
            destination_snapshot,
        } => {
            let debit_payload: InterChannelDebitPayload =
                live_payload("receive debit payload", debit_payload)?;
            let source_artifact: Box<LiveInterChannelSendArtifact> =
                live_payload("receive source artifact", source_artifact)?;
            let fund_import_state: ChannelState =
                live_payload("receive fund-import state", fund_import_state)?;
            let destination_snapshot: ChannelSnapshot =
                live_payload("receive destination snapshot", destination_snapshot)?;
            let level = live.level;
            let receipt = live.service(channel_id, producer)?.receive_inter_channel(
                producer,
                &producer_receipt,
                &debit_payload,
                &descriptor,
                &source_artifact,
                &fund_import_state,
                &destination_snapshot,
                level,
            )?;
            to_value(serde_json::to_value(receipt))
        }
        LiveCommand::LiveLateClaimStarts { channel_id, finalized_settled_tx_chain } => {
            let starts = live
                .service(channel_id, producer)?
                .late_claim_start_candidates(finalized_settled_tx_chain)
                .map_err(|e| LiveBalanceServiceError::InvalidRequest(format!("late claim starts: {e:#}")))?;
            to_value(Ok(serde_json::json!({ "starts": starts })))
        }
        LiveCommand::LiveLateClaimStartBacking {
            channel_id,
            finalized_settled_tx_chain,
            finalized_token_funds_digest,
            start_commitment,
            closed_head,
        } => {
            let closed_head: Option<ChannelState> =
                closed_head.map(|head| live_payload("closed head", head)).transpose()?;
            let backing = live
                .service(channel_id, producer)?
                .late_claim_start_backing(
                    producer,
                    finalized_settled_tx_chain,
                    finalized_token_funds_digest,
                    start_commitment,
                    closed_head.as_ref(),
                )
                .map_err(|e| LiveBalanceServiceError::InvalidRequest(format!("late claim start backing: {e:#}")))?;
            to_value(serde_json::to_value(backing))
        }
        LiveCommand::LivePrepareLateDeposit {
            channel_id,
            close_intent_digest,
            final_balance_state_h1,
            finalized_settled_tx_chain,
            start_commitment,
            request,
            deposit_salt,
        } => {
            let invalid = |e: anyhow::Error| LiveBalanceServiceError::InvalidRequest(format!("late deposit: {e:#}"));
            let service = live.service(channel_id, producer)?;
            let circuit = service.late_deposit_circuit();
            let checkpoint = service
                .late_deposit_checkpoint(
                    circuit,
                    close_intent_digest,
                    final_balance_state_h1,
                    finalized_settled_tx_chain,
                    start_commitment,
                )
                .map_err(invalid)?;
            let retained = checkpoint.retained_deposit.is_some();
            let (request, deposit_salt) = match (request, deposit_salt, checkpoint.retained_deposit) {
                (Some(request), Some(salt), _) => (request, salt),
                (None, None, Some(kept)) => (kept.request, kept.deposit_salt),
                // A deposit received here keeps its salt in its retained pre-receive generation, so
                // it needs no salt from the caller whichever generation the close ended on.
                (Some(request), None, _) => match service.retained_deposit_salt(&request) {
                    Some(salt) => (request, salt),
                    None => {
                        return Err(LiveBalanceServiceError::InvalidRequest(
                            "late deposit: this deposit was never received here; pass its `depositSalt` too".into(),
                        ))
                    }
                },
                _ => {
                    return Err(LiveBalanceServiceError::InvalidRequest(
                        "late deposit: pass `request` (and `depositSalt` when the deposit was never received \
                         here), or neither when the start is the deposit's own retained pre-receive generation"
                            .into(),
                    ))
                }
            };
            let prepared = service
                .prepare_late_deposit(&checkpoint.checkpoint, circuit, producer, &request, deposit_salt)
                .map_err(invalid)?;
            to_value(serde_json::to_value(serde_json::json!({
                "fromRetainedPreReceiveGeneration": retained,
                "startSource": checkpoint.source,
                "request": request,
                "prepared": prepared,
            })))
        }
        LiveCommand::LivePrepareLateIncoming {
            channel_id,
            close_intent_digest,
            final_balance_state_h1,
            finalized_settled_tx_chain,
            start_commitment,
            descriptor,
            source_artifact,
            recipient_binding,
            registered_member_set_commitment,
        } => {
            let invalid = |e: anyhow::Error| LiveBalanceServiceError::InvalidRequest(format!("late incoming: {e:#}"));
            let source_artifact: Box<LiveInterChannelSendArtifact> =
                live_payload("late incoming source artifact", source_artifact)?;
            let recipient_binding: Box<LateRecipientBindingArtifact> =
                live_payload("late incoming recipient binding", recipient_binding)?;
            let service = live.service(channel_id, producer)?;
            let circuit = service.late_incoming_circuit().map_err(invalid)?;
            let checkpoint = service
                .late_incoming_checkpoint(
                    circuit,
                    close_intent_digest,
                    final_balance_state_h1,
                    finalized_settled_tx_chain,
                    start_commitment,
                )
                .map_err(invalid)?;
            let prepared = service
                .prepare_late_inter_channel_with_binding(
                    &checkpoint,
                    producer,
                    &descriptor,
                    &source_artifact,
                    &recipient_binding,
                    registered_member_set_commitment,
                )
                .map_err(invalid)?;
            to_value(serde_json::to_value(serde_json::json!({
                "recipientHead": if prepared.signed_head_member_set.is_some() { "signedHead" } else { "closedHead" },
                "prepared": prepared,
            })))
        }
    }
}

fn execute_command(
    command: ServiceCommand,
    producer: &mut BlockProducerService,
    mut validity: Option<&mut ValidityProverService>,
    l1: Option<&L1FinalizationRpcConfig>,
    mut live: Option<&mut LiveState>,
) -> Result<serde_json::Value, (&'static str, String)> {
    // A command that may prove a new validity candidate first tells the prover where the live
    // channels' exit kits are anchored, so the candidate ends at such a state
    // (`validity_prover_service::candidate_span_end`).
    if matches!(
        &command,
        ServiceCommand::Validity(ValidityCommand::ProveValidity { .. })
            | ServiceCommand::Live(LiveCommand::LiveBurnPayoutArtifacts { .. })
    ) {
        if let (Some(validity), Some(live)) = (validity.as_deref_mut(), live.as_deref_mut()) {
            validity.set_exit_kit_anchors(live.exit_kit_anchors(producer));
        }
    }
    match command {
        ServiceCommand::Live(command) => {
            let live = live.ok_or_else(|| {
                (
                    "live_not_configured",
                    "start the daemon with --live-root to enable live-balance commands".to_string(),
                )
            })?;
            match (command, validity) {
                (
                    LiveCommand::LiveBurnPayoutArtifacts {
                        channel_id,
                        producer_request_id,
                        descriptor,
                        withdrawal_prover,
                    },
                    Some(validity),
                ) => execute_finalizable_burn_payout(
                    live,
                    producer,
                    validity,
                    l1,
                    channel_id,
                    &producer_request_id,
                    &descriptor,
                    &withdrawal_prover,
                ),
                // Without the resident validity prover (devnet): prove at the current head.
                (command, _) => execute_live_command(command, live, producer)
                    .map_err(|error| (error.code(), error.to_string())),
            }
        }
        ServiceCommand::Producer(command) => {
            // A terminal close-funding block irreversibly zeroes the live private-asset vector.
            // A NEW request may only become a durable, frozen prepare when the validity cursor is
            // L1-bound and exactly caught up. Exact prepared/committed replay is allowed first so
            // crash recovery can continue while its one-block proof is pending. No remote command
            // can commit the prepare; only a canonical finalized L1 validity acknowledgement can.
            if let BlockProducerCommand::PrepareCloseFunding {
                request_id,
                signed_state,
                plan,
            } = &command
            {
                // `signed_state`/`plan` travel as `serde_json::Value` (see `BlockProducerCommand`);
                // materialize them with serde_json's own key coercion before the typed calls.
                let signed_state: ChannelState = serde_json::from_value(signed_state.clone())
                    .map_err(|e| {
                        (
                            "invalid_json",
                            format!("invalid close-funding signed state: {e}"),
                        )
                    })?;
                let plan: CloseFundingPlan = serde_json::from_value(plan.clone())
                    .map_err(|e| ("invalid_json", format!("invalid close-funding plan: {e}")))?;
                let committed = producer
                    .receipt_for_close_funding(request_id, &signed_state, &plan)
                    .map_err(|error| (error.code(), error.to_string()))?;
                let prepared = producer
                    .prepared_receipt_for_close_funding(request_id, &signed_state, &plan)
                    .map_err(|error| (error.code(), error.to_string()))?;
                if committed.is_none() && prepared.is_none() {
                    let validity = validity.as_deref_mut().ok_or_else(|| {
                        (
                            "validity_not_configured",
                            "terminal close funding requires the resident validity prover and L1 read-back"
                                .to_string(),
                        )
                    })?;
                    let l1 = l1.ok_or_else(|| {
                        (
                            "validity_invalid_configuration",
                            "terminal close funding requires operator-owned L1 finality configuration"
                                .to_string(),
                        )
                    })?;
                    validity
                        .bind_or_revalidate_l1_authority(l1)
                        .and_then(|_| require_terminal_close_funding_readiness(validity, producer))
                        .map_err(|error| (error.code(), error.to_string()))?;
                }
            }
            producer
                .execute(command)
                .and_then(|result| {
                    serde_json::to_value(result).map_err(|error| {
                        BlockProducerServiceError::Journal(format!(
                            "serialize producer response: {error}"
                        ))
                    })
                })
                .map_err(|error| (error.code(), error.to_string()))
        }
        ServiceCommand::Validity(command) => execute_validity_command(
            command,
            producer,
            validity.ok_or_else(|| {
                (
                    "validity_not_configured",
                    "start the daemon with --validity-snapshot and L1 read-back options".into(),
                )
            })?,
            l1,
        )
        .map_err(|error| (error.code(), error.to_string())),
    }
}

/// Terminal funding is safe to admit only from a producer head already finalized on L1. The
/// following terminal block then forms a single-block candidate, so the posting driver never has
/// to guess historical boundaries for live deposit/registration accumulators.
fn require_terminal_close_funding_readiness(
    validity: &ValidityProverService,
    producer: &BlockProducerService,
) -> Result<(), ValidityProverServiceError> {
    validity.reconcile(producer)?;
    let status = validity.status()?;
    if status.candidate.is_some() {
        return Err(ValidityProverServiceError::Conflict(
            "a validity candidate is already pending L1 acknowledgement".into(),
        ));
    }
    let producer_anchor = producer.current_anchor()?;
    if !finalized_at(&status, &producer_anchor) {
        return Err(ValidityProverServiceError::ProducerReconciliation(format!(
            "terminal close funding requires a fully finalized producer head; L1-bound anchor is generation {} block {}, producer is generation {} block {}",
            status.finalized_anchor.generation,
            status.finalized_anchor.block_number,
            producer_anchor.generation,
            producer_anchor.block_number
        )));
    }
    Ok(())
}

/// The L1-finalized validity cursor IS this producer anchor.
fn finalized_at(status: &ValidityProverStatus, anchor: &BlockProducerAnchor) -> bool {
    status.finalized_anchor == *anchor
        && status.finalized_block_number == anchor.block_number
        && status.finalized_extended_state_commitment == anchor.extended_state_commitment
}

/// This validity candidate ends exactly at the producer anchor, so acknowledging it on L1 makes
/// the anchor's extended state commitment an `isFinalizedStateRoot`.
fn candidate_ends_at(candidate: &ValidityCandidateReceipt, anchor: &BlockProducerAnchor) -> bool {
    candidate.producer_anchor == *anchor
        && candidate.final_block_number == anchor.block_number
        && candidate.final_extended_state_commitment == anchor.extended_state_commitment
}

/// Stable message fragment of the one burn-payout refusal a relay resolves by publishing: an
/// older validity candidate must be acknowledged on L1 before a new one can cover the burn.
const BURN_PAYOUT_PENDING_CANDIDATE: &str = "validity candidate pending L1 acknowledgement";

/// The producer head carries the L1-finalized ROOT, possibly at a later journal generation.
///
/// A journal entry that produces no block (an off-chain head sync: an in-channel send, a delegate
/// join, an inter-channel credit import) advances the producer's generation and entry hash and
/// leaves the block number, the extended state commitment and the block-producer signature chain
/// exactly as they were. L1 pays a withdrawal proof against the ROOT
/// (`IntmaxRollup.isFinalizedStateRoot`), so such a head is as payable as the finalized anchor
/// itself, and there is nothing to prove past it: `prove_candidate` refuses with "has not
/// advanced past finalized block".
///
/// Found by the 2026-12-18 public-chain rehearsal: since an inter-channel credit is imported
/// AFTER its source block is finalized (hunt-2 T1-5), that import is a sync entry on top of a
/// finalized head, and a burn payout requested then waited for good.
fn finalized_root_at(status: &ValidityProverStatus, head: &BlockProducerAnchor) -> bool {
    status.finalized_block_number == head.block_number
        && status.finalized_extended_state_commitment == head.extended_state_commitment
        && status.finalized_anchor.block_number == head.block_number
        && status.finalized_anchor.bp_sig_chain == head.bp_sig_chain
}

/// The pending candidate ends at the producer head's ROOT, possibly at an earlier journal
/// generation (see [`finalized_root_at`]): acknowledging it makes the head's root payable.
fn candidate_root_ends_at(
    candidate: &ValidityCandidateReceipt,
    head: &BlockProducerAnchor,
) -> bool {
    candidate.final_block_number == head.block_number
        && candidate.final_extended_state_commitment == head.extended_state_commitment
        && candidate.producer_anchor.block_number == head.block_number
        && candidate.producer_anchor.bp_sig_chain == head.bp_sig_chain
}

#[derive(Debug, PartialEq, Eq)]
enum BurnPayoutAnchorPlan {
    /// The current head is the L1-finalized cursor: its root is already payable.
    Finalized,
    /// The pending candidate ends at the current head: its root becomes payable on acknowledgement.
    PendingCandidate,
    /// Prove a new candidate ending at the current head under this deterministic request id.
    ProveCandidate { request_id: String },
}

/// Decide how a burn payout proved at `head` becomes payable on L1.
///
/// L1 pays a withdrawal proof only against a root that ends a finalized validity batch
/// (`IntmaxRollup.isFinalizedStateRoot`), while the live prover anchors the payout at the
/// producer's current head. So the head must be the finalized cursor, or the end of the one
/// pending candidate, or become the end of a new candidate proved in the same daemon command (the
/// daemon is single-threaded, so no block can be admitted in between). A pending candidate that
/// ends elsewhere blocks a new one; the relay publishes it and retries.
fn burn_payout_anchor_plan(
    status: &ValidityProverStatus,
    head: &BlockProducerAnchor,
    prepared: Option<&BlockProducerAnchor>,
) -> Result<BurnPayoutAnchorPlan, ValidityProverServiceError> {
    if finalized_root_at(status, head) {
        return Ok(BurnPayoutAnchorPlan::Finalized);
    }
    if let Some(candidate) = &status.candidate {
        if candidate_root_ends_at(candidate, head) {
            return Ok(BurnPayoutAnchorPlan::PendingCandidate);
        }
        return Err(ValidityProverServiceError::Conflict(format!(
            "{BURN_PAYOUT_PENDING_CANDIDATE}: candidate {:?} ends at producer generation {} \
             block {}, but the burn payout is proved at the head, generation {} block {}; \
             publish and acknowledge that candidate, then retry",
            candidate.request_id,
            candidate.producer_anchor.generation,
            candidate.producer_anchor.block_number,
            head.generation,
            head.block_number
        )));
    }
    if let Some(prepared) = prepared {
        // `prove_candidate` would target the non-authoritative staged block, whose root is not
        // the head the payout is proved against (and may never be committed).
        return Err(ValidityProverServiceError::Conflict(format!(
            "a staged producer block (generation {} block {}) freezes the authoritative head; \
             retry the burn payout after it is committed or abandoned",
            prepared.generation, prepared.block_number
        )));
    }
    Ok(BurnPayoutAnchorPlan::ProveCandidate {
        request_id: format!("burn-payout:{}:{}", head.generation, head.block_number),
    })
}

/// `liveBurnPayoutArtifacts` with the resident validity prover: anchor the payout proof at an
/// L1-finalizable root, atomically with respect to the producer. The response is the unchanged
/// artifacts JSON; its `producerAnchor` is the finalized or candidate head (>= the burn block).
#[allow(clippy::too_many_arguments)]
fn execute_finalizable_burn_payout(
    live: &mut LiveState,
    producer: &mut BlockProducerService,
    validity: &mut ValidityProverService,
    l1: Option<&L1FinalizationRpcConfig>,
    channel_id: ChannelId,
    producer_request_id: &str,
    descriptor: &InterChannelTransferDescriptor,
    withdrawal_prover: &str,
) -> Result<serde_json::Value, (&'static str, String)> {
    let validity_error = |error: ValidityProverServiceError| (error.code(), error.to_string());
    let live_error = |error: LiveBalanceServiceError| (error.code(), error.to_string());
    let prover = withdrawal_prover.parse::<Address>().map_err(|e| {
        live_error(LiveBalanceServiceError::InvalidRequest(format!(
            "parse withdrawal_prover: {e}"
        )))
    })?;
    let l1 = l1.ok_or_else(|| {
        validity_error(ValidityProverServiceError::InvalidConfiguration(
            "a burn payout on a public chain requires operator-owned L1 finality configuration"
                .into(),
        ))
    })?;
    let producer: &BlockProducerService = producer;
    let mut finalized = None;
    let head = (|| {
        validity.bind_or_revalidate_l1_authority(l1)?;
        validity.reconcile(producer)?;
        let status = validity.status()?;
        finalized = Some(status.finalized_anchor.clone());
        let head = producer.current_anchor()?;
        let prepared = producer.prepared_anchor()?;
        match burn_payout_anchor_plan(&status, &head, prepared.as_ref())? {
            BurnPayoutAnchorPlan::Finalized | BurnPayoutAnchorPlan::PendingCandidate => {}
            BurnPayoutAnchorPlan::ProveCandidate { request_id } => {
                let candidate = validity.prove_candidate(request_id, producer)?;
                if !candidate_ends_at(&candidate, &head) {
                    // A candidate ends at the first pending signed block (hunt-2 T1-6), so an
                    // older channel block ahead of the burn is proved first. Same refusal, and
                    // same remedy, as a candidate that was already pending.
                    return Err(ValidityProverServiceError::Conflict(format!(
                        "{BURN_PAYOUT_PENDING_CANDIDATE}: candidate {:?} ends at producer \
                         generation {} block {}, before the head (generation {} block {}) the \
                         burn payout is proved against; publish and acknowledge that candidate, \
                         then retry",
                        candidate.request_id,
                        candidate.producer_anchor.generation,
                        candidate.producer_anchor.block_number,
                        head.generation,
                        head.block_number
                    )));
                }
            }
        }
        Ok(head)
    })();
    // The head is not payable while an older candidate is pending, and other channels can keep
    // one pending for ever (one new block per round). The L1-finalized root is payable now: use
    // it when it already includes the burn. When it does not, the answer is the refusal above.
    let head = match (head, finalized) {
        (Err(pending), Some(finalized))
            if pending.to_string().contains(BURN_PAYOUT_PENDING_CANDIDATE) =>
        {
            match live.service(channel_id, producer).and_then(|service| {
                service.burn_payout_artifacts_at(
                    producer,
                    &finalized,
                    producer_request_id,
                    descriptor,
                    prover,
                )
            }) {
                Ok(artifacts) if artifacts.producer_anchor == finalized => {
                    return serde_json::to_value(artifacts).map_err(|e| {
                        live_error(LiveBalanceServiceError::Snapshot(format!(
                            "serialize live response: {e}"
                        )))
                    });
                }
                _ => return Err(validity_error(pending)),
            }
        }
        (head, _) => head.map_err(validity_error)?,
    };
    let artifacts = live
        .service(channel_id, producer)
        .and_then(|service| {
            service.burn_payout_artifacts(producer, producer_request_id, descriptor, prover)
        })
        .map_err(live_error)?;
    if artifacts.producer_anchor != head {
        return Err(validity_error(
            ValidityProverServiceError::ProducerReconciliation(
                "burn payout proof is not anchored at the L1-finalizable producer head".into(),
            ),
        ));
    }
    serde_json::to_value(artifacts).map_err(|e| {
        live_error(LiveBalanceServiceError::Snapshot(format!(
            "serialize live response: {e}"
        )))
    })
}

fn execute_validity_command(
    command: ValidityCommand,
    producer: &mut BlockProducerService,
    validity: &mut ValidityProverService,
    l1: Option<&L1FinalizationRpcConfig>,
) -> Result<serde_json::Value, ValidityProverServiceError> {
    // Every command can expose or derive fund-authoritative state.  Revalidate the current
    // finalized head, canonical checkpoint and persisted finalization receipt on every command,
    // rather than trusting the one-time startup check for the lifetime of the daemon.  A new
    // acknowledgement is the sole exception here: L1 has necessarily advanced beyond the local
    // finalized state, so its method verifies and adopts that exact receipt atomically.  The
    // idempotent acknowledgement branch performs this same preflight internally before replay.
    if validity_command_requires_preflight(&command) {
        let l1 = l1.ok_or_else(|| {
            ValidityProverServiceError::InvalidConfiguration(
                "L1 finalization read-back is not configured".into(),
            )
        })?;
        validity.bind_or_revalidate_l1_authority(l1)?;
    }
    let value = match command {
        ValidityCommand::ValidityStatus => serde_json::to_value(validity.status()?),
        ValidityCommand::ProveValidity { request_id } => {
            serde_json::to_value(validity.prove_candidate(request_id, producer)?)
        }
        ValidityCommand::ValidityArtifact => {
            let artifact = validity.candidate_artifact()?;
            return Ok(match artifact {
                None => serde_json::Value::Null,
                Some(artifact) => serde_json::json!({
                    "receipt": artifact.receipt,
                    "prover": artifact.prover,
                    "initialExtendedState": artifact.initial_extended_state,
                    "finalExtendedState": artifact.final_extended_state,
                    // Hex avoids the very large JSON number-array encoding while this control
                    // protocol remains JSONL. The proof itself is canonical plonky2 binary.
                    "validityProof": format!("0x{}", hex::encode(artifact.validity_proof)),
                }),
            });
        }
        ValidityCommand::ValidityPostingArtifact => {
            let artifact = validity.posting_artifact(producer)?;
            return Ok(match artifact {
                None => serde_json::Value::Null,
                Some(a) => serde_json::to_value(a).map_err(|e| {
                    ValidityProverServiceError::Snapshot(format!(
                        "serialize validity posting artifact: {e}"
                    ))
                })?,
            });
        }
        ValidityCommand::ValidityFinalizeArtifact => {
            let artifact = validity.finalize_artifact()?;
            return Ok(match artifact {
                None => serde_json::Value::Null,
                Some(a) => serde_json::to_value(a).map_err(|e| {
                    ValidityProverServiceError::Proving(format!("serialize finalize artifact: {e}"))
                })?,
            });
        }
        ValidityCommand::AcknowledgeValidity {
            request_id,
            candidate_id,
            transaction_hash,
        } => {
            let l1 = l1.ok_or_else(|| {
                ValidityProverServiceError::InvalidConfiguration(
                    "L1 finalization read-back is not configured".into(),
                )
            })?;
            serde_json::to_value(validity.acknowledge_candidate_from_l1(
                request_id,
                candidate_id,
                transaction_hash,
                l1,
                producer,
            )?)
        }
    }
    .map_err(|error| {
        ValidityProverServiceError::Snapshot(format!("serialize validity response: {error}"))
    })?;
    Ok(value)
}

/// A new acknowledgement must first compare the candidate against the newly advanced L1 state;
/// all other commands require the local finalized state to match current L1 before execution.
fn validity_command_requires_preflight(command: &ValidityCommand) -> bool {
    !matches!(command, ValidityCommand::AcknowledgeValidity { .. })
}

fn write_error(writer: &mut impl io::Write, code: &str, message: String) {
    write_json_line(
        writer,
        &ErrorResponse {
            ok: false,
            error: ErrorBody { code, message },
        },
    );
}

fn write_json_line(writer: &mut impl io::Write, value: &impl Serialize) {
    if let Err(error) = serde_json::to_writer(&mut *writer, value)
        .and_then(|_| writer.write_all(b"\n").map_err(serde_json::Error::io))
        .and_then(|_| writer.flush().map_err(serde_json::Error::io))
    {
        eprintln!("block-producer stdout failed: {error}");
        std::process::exit(1);
    }
}

/// Read one line without allowing an attacker to make `read_line` grow an unbounded allocation.
/// Once the limit is crossed, the rest of that line is drained before the next command is parsed.
fn read_bounded_line(reader: &mut impl io::BufRead) -> io::Result<BoundedLine> {
    let mut line = Vec::new();
    let mut too_large = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if line.is_empty() && !too_large {
                Ok(BoundedLine::Eof)
            } else if too_large {
                Ok(BoundedLine::TooLarge)
            } else {
                Ok(BoundedLine::Line(line))
            };
        }
        let take = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |index| index + 1);
        if !too_large {
            if line.len().saturating_add(take) > MAX_COMMAND_BYTES {
                too_large = true;
                line.clear();
            } else {
                line.extend_from_slice(&available[..take]);
            }
        }
        let ended = available[take - 1] == b'\n';
        reader.consume(take);
        if ended {
            return if too_large {
                Ok(BoundedLine::TooLarge)
            } else {
                Ok(BoundedLine::Line(line))
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The deployment pin is process configuration of every producer, not of the validity prover:
    /// both flags parse without `--validity-snapshot`, and never one without the other.
    #[test]
    fn deployment_pin_flags_do_not_need_a_validity_snapshot() {
        let rollup = "0x1111111111111111111111111111111111111111";
        let args = Args::try_parse_from([
            "block-producer-service",
            "--journal",
            "journal.json",
            "--l1-chain-id",
            "11155111",
            "--l1-rollup",
            rollup,
        ])
        .expect("pin flags without --validity-snapshot");
        assert_eq!(args.l1_chain_id, Some(11155111));
        assert_eq!(args.l1_rollup.as_deref(), Some(rollup));
        assert!(args.validity_snapshot.is_none());
        for lone in [["--l1-chain-id", "1"], ["--l1-rollup", rollup]] {
            assert!(
                Args::try_parse_from(
                    ["block-producer-service", "--journal", "journal.json"]
                        .into_iter()
                        .chain(lone)
                )
                .is_err()
            );
        }
    }

    #[test]
    fn public_ack_command_cannot_supply_a_caller_asserted_l1_ack() {
        let candidate = "0x1111111111111111111111111111111111111111111111111111111111111111";
        let transaction = "0x2222222222222222222222222222222222222222222222222222222222222222";
        let valid = format!(
            r#"{{"command":"acknowledgeValidity","requestId":"ack-1","candidateId":"{candidate}","transactionHash":"{transaction}"}}"#
        );
        assert!(serde_json::from_str::<ServiceCommand>(&valid).is_ok());

        let forged = format!(
            r#"{{"command":"acknowledgeValidity","requestId":"ack-1","candidateId":"{candidate}","transactionHash":"{transaction}","acknowledgement":{{"chainId":1,"blockNumber":1,"finalExtendedStateCommitment":"{candidate}"}}}}"#
        );
        assert!(
            serde_json::from_str::<ServiceCommand>(&forged).is_err(),
            "the JSONL boundary must never deserialize caller-asserted L1 evidence"
        );
    }

    fn anchor(generation: u64) -> BlockProducerAnchor {
        let tag = |offset: u32| {
            use intmax3_zkp::ethereum_types::u32limb_trait::U32LimbTrait as _;
            Bytes32::from_u32_slice(&[0, 0, 0, 0, 0, 0, offset, generation as u32]).unwrap()
        };
        BlockProducerAnchor {
            generation,
            entry_hash: tag(1),
            block_number: generation,
            timestamp: 100 + generation,
            extended_state_commitment: tag(2),
            bp_sig_chain: tag(3),
        }
    }

    fn candidate(request_id: &str, end: &BlockProducerAnchor) -> ValidityCandidateReceipt {
        ValidityCandidateReceipt {
            request_id: request_id.into(),
            candidate_id: Bytes32::default(),
            producer_anchor: end.clone(),
            initial_block_number: 0,
            final_block_number: end.block_number,
            initial_extended_state_commitment: Bytes32::default(),
            final_extended_state_commitment: end.extended_state_commitment,
            signature_event_count: 0,
            metrics: intmax3_zkp::validity_prover_service::ValidityProofMetrics {
                block_count: 0,
                appended_signature_event_count: 0,
                block_chain_elapsed_ms: 0,
                aggregate_list_elapsed_ms: 0,
                validity_elapsed_ms: 0,
                total_elapsed_ms: 0,
                block_chain_proof_bytes: 0,
                aggregate_list_proof_bytes: 0,
                validity_proof_bytes: 0,
                block_chain_public_inputs: 0,
                aggregate_list_public_inputs: 0,
                validity_public_inputs: 0,
                peak_rss_bytes: 0,
            },
        }
    }

    fn status(
        finalized: &BlockProducerAnchor,
        pending: Option<ValidityCandidateReceipt>,
    ) -> ValidityProverStatus {
        ValidityProverStatus {
            snapshot_version: 3,
            circuit_fingerprint: Bytes32::default(),
            circuit_construction_count: 1,
            circuit_build_elapsed_ms: 0,
            circuit_build_peak_rss_bytes: 0,
            prover: Address::default(),
            finalized_anchor: finalized.clone(),
            finalized_block_number: finalized.block_number,
            finalized_extended_state_commitment: finalized.extended_state_commitment,
            finalized_signature_event_count: 0,
            candidate: pending,
            acknowledgement_count: 0,
        }
    }

    #[test]
    fn burn_payout_is_anchored_only_at_an_l1_finalizable_head() {
        let finalized = anchor(4);
        let head = anchor(7);

        // The head is the finalized cursor: payable now, nothing to prove.
        assert_eq!(
            burn_payout_anchor_plan(&status(&head, None), &head, None).unwrap(),
            BurnPayoutAnchorPlan::Finalized
        );
        // The pending candidate ends at the head: payable once it is acknowledged.
        assert_eq!(
            burn_payout_anchor_plan(
                &status(&finalized, Some(candidate("relay-7", &head))),
                &head,
                None
            )
            .unwrap(),
            BurnPayoutAnchorPlan::PendingCandidate
        );
        // A pending candidate ending elsewhere blocks: the relay publishes it and retries.
        let error = burn_payout_anchor_plan(
            &status(&finalized, Some(candidate("relay-5", &anchor(5)))),
            &head,
            None,
        )
        .unwrap_err();
        assert_eq!(error.code(), "validity_conflict");
        assert!(
            error
                .to_string()
                .contains("validity candidate pending L1 acknowledgement"),
            "{error}"
        );
        // Nothing pending: prove a candidate ending at the head under a deterministic id.
        assert_eq!(
            burn_payout_anchor_plan(&status(&finalized, None), &head, None).unwrap(),
            BurnPayoutAnchorPlan::ProveCandidate {
                request_id: "burn-payout:7:7".into()
            }
        );
        // A head that only moved by block-free journal entries (off-chain head syncs: same block,
        // same root, later generation) over the finalized cursor is payable now; over the pending
        // candidate's end it is payable on acknowledgement. Neither needs, or can have, a new
        // candidate ("has not advanced past finalized block").
        use intmax3_zkp::ethereum_types::u32limb_trait::U32LimbTrait as _;
        let mut synced = head.clone();
        synced.generation += 2;
        synced.entry_hash = Bytes32::from_u32_slice(&[9; 8]).unwrap();
        assert_ne!(synced, head);
        assert_eq!(
            burn_payout_anchor_plan(&status(&head, None), &synced, None).unwrap(),
            BurnPayoutAnchorPlan::Finalized
        );
        assert_eq!(
            burn_payout_anchor_plan(
                &status(&finalized, Some(candidate("relay-7", &head))),
                &synced,
                None
            )
            .unwrap(),
            BurnPayoutAnchorPlan::PendingCandidate
        );
        // Another root at the same block number is NOT the finalized root.
        let mut other_root = synced.clone();
        other_root.extended_state_commitment = Bytes32::from_u32_slice(&[7; 8]).unwrap();
        assert!(matches!(
            burn_payout_anchor_plan(&status(&head, None), &other_root, None).unwrap(),
            BurnPayoutAnchorPlan::ProveCandidate { .. }
        ));
        // A staged (non-authoritative) block would become the candidate target instead: refuse.
        let staged = anchor(8);
        assert!(matches!(
            burn_payout_anchor_plan(&status(&finalized, None), &head, Some(&staged)),
            Err(ValidityProverServiceError::Conflict(_))
        ));
    }

    #[test]
    fn every_non_ack_validity_command_requires_continuous_l1_preflight() {
        let candidate_id = Bytes32::default();
        for command in [
            ValidityCommand::ValidityStatus,
            ValidityCommand::ProveValidity {
                request_id: "prove".into(),
            },
            ValidityCommand::ValidityArtifact,
            ValidityCommand::ValidityPostingArtifact,
            ValidityCommand::ValidityFinalizeArtifact,
        ] {
            assert!(validity_command_requires_preflight(&command));
        }
        assert!(!validity_command_requires_preflight(
            &ValidityCommand::AcknowledgeValidity {
                request_id: "ack".into(),
                candidate_id,
                transaction_hash: candidate_id,
            }
        ));
    }
}
