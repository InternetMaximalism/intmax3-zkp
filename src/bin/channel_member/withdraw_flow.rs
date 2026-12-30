//! The stages of the `withdraw` command, in the order `cmd_withdraw` runs them.

use super::*;

/// The optional ERC-20 settlement lane (Multitoken Phase 5b). `WD_ERC20_TOKEN` (registered base
/// token index) + `WD_ERC20_AMOUNT` (deposited == withdrawn amount) + `WD_ERC20_TOKEN_ADDR` (the
/// ERC-20 contract, for the on-chain approve + deposit calls). The lane adds a second deposit to
/// the deposit block and produces a second withdrawal chain paid to the manager via
/// `withdrawERC20` → `pullChannelTokenFunds`.
pub(crate) struct Erc20WithdrawalLane {
    pub(crate) token_index: u32,
    pub(crate) amount: u64,
    pub(crate) token_address: String,
}

/// Everything `withdraw` resolves locally before it proves or sends anything.
pub(crate) struct WithdrawPlan {
    pub(crate) manager: String,
    pub(crate) rpc: String,
    pub(crate) contracts_dir: PathBuf,
    pub(crate) rollup: String,
    pub(crate) chain_id: u64,
    pub(crate) l1_signer: L1Signer,
    pub(crate) channel_id: u32,
    pub(crate) depositor_hex: String,
    pub(crate) depositor: Address,
    pub(crate) manager_addr: Address,
    pub(crate) integrated: bool,
    pub(crate) deposit_amount: u64,
    pub(crate) withdrawal_amount: u64,
    pub(crate) deposit_salt: Option<Salt>,
    pub(crate) cli_members: Option<Vec<MemberKeys>>,
    pub(crate) erc20: Option<Erc20WithdrawalLane>,
}

impl WithdrawPlan {
    pub(crate) fn resolve(args: &[String]) -> Self {
        let manager = args
            .get(1)
            .cloned()
            .unwrap_or_else(|| die("withdraw needs <manager_addr> [rpc_url]"));
        let rpc = args
            .get(2)
            .cloned()
            .unwrap_or_else(|| "http://localhost:8545".to_string());
        // F4: resolve + validate the contracts checkout FIRST. `withdraw` is the longest pipeline
        // in this binary (channel-withdrawal proof set, then 3 blob posts, then finalize) and it
        // did not touch the checkout until the `finalize` step near the end — so a path error used
        // to cost the entire proof AND leave real on-chain state half-advanced. See
        // `require_contracts_dir`.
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
        // Resolve every local prerequisite before touching the network. Besides making
        // diagnostics deterministic, this keeps an unavailable RPC from hiding an unusable
        // checkout or missing rollup configuration before the expensive withdrawal proof path
        // starts.
        let chain_id = rpc_chain_id(&rpc);
        full_withdrawal_release_gate(chain_id).unwrap_or_else(|error| die(error));
        let l1_signer = L1Signer::for_chain_id(chain_id);
        let channel_id = channel_id_env();

        // The depositor MUST be the EOA that sends `deposit()` (its address is folded into block
        // 2's hash). Pin it to the funding key's address so the on-chain msg.sender reproduces the
        // proof.
        let depositor_hex = l1_signer.address();
        let depositor = Address::from_hex(&depositor_hex)
            .unwrap_or_else(|e| die(format!("parse depositor address: {e:?}")));
        let manager_addr = Address::from_hex(manager.trim())
            .unwrap_or_else(|e| die(format!("parse manager address {manager}: {e:?}")));

        // P5-B: INTEGRATED (a backed channel from `setup-backing`) vs STANDALONE (self-contained
        // P4 path). Integrated binds the withdrawal to the channel's REAL co-signing members +
        // REAL deposit so ONE on-chain registration + deposit serves both the close and withdraw
        // paths. Standalone keeps the P4 behavior (self-generated registration + its own deposit,
        // env-tunable amounts).
        //
        // CORRECTED (deposit-import-threat-model.md §10.4): this comment used to claim "the
        // deposit was already made on-chain by `setup-backing`, so we do NOT deposit again here".
        // That is FALSE and was load-bearing for a security argument — `withdraw` ALWAYS makes its
        // own `deposit()` (step 3), in integrated mode too. Its hash is now backfilled into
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
            // ACTIVE set = 3 members + delegate. Option B: `build_channel_withdrawal` registers
            // the COSIGNER slice only (delegate_count = 0), matching `export-reg-record`'s
            // cosigner-only deploy registration, so finalize matches.
            //
            // B-2 (RESOLVED, doc/tasks/b2-delegate-close-threat-model.md): an on-chain CLOSE of a
            // delegate-bearing channel still exposes its live `delegate_count` in the close PI,
            // and the Manager's registered count is now a FLOOR rather than an exact expected
            // value, so the mismatch is no longer a refusal. `export-reg-record` may (and does)
            // keep emitting `delegate_count = 0` — under Option B that is CORRECT by design, not a
            // tolerated gap: L1 registration is cosigners-only and the delegate half of the
            // boundary is rooted in the N-of-N cosigner signature over the H1 that limb 94
            // decommits.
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

        let erc20 = match (
            std::env::var("WD_ERC20_TOKEN").ok(),
            std::env::var("WD_ERC20_AMOUNT").ok(),
            std::env::var("WD_ERC20_TOKEN_ADDR").ok(),
        ) {
            (Some(t), Some(a), Some(addr)) => {
                let token_address = addr
                    .parse::<Address>()
                    .unwrap_or_else(|error| die(format!("bad WD_ERC20_TOKEN_ADDR: {error}")))
                    .to_string();
                Some(Erc20WithdrawalLane {
                    token_index: t.parse().unwrap_or_else(|_| die("bad WD_ERC20_TOKEN")),
                    amount: a.parse().unwrap_or_else(|_| die("bad WD_ERC20_AMOUNT")),
                    token_address,
                })
            }
            (None, None, None) => None,
            _ => die("set ALL of WD_ERC20_TOKEN / WD_ERC20_AMOUNT / WD_ERC20_TOKEN_ADDR, or none"),
        };

        Self {
            manager,
            rpc,
            contracts_dir,
            rollup,
            chain_id,
            l1_signer,
            channel_id,
            depositor_hex,
            depositor,
            manager_addr,
            integrated,
            deposit_amount,
            withdrawal_amount,
            deposit_salt,
            cli_members,
            erc20,
        }
    }

    fn operation_key(&self) -> FullWithdrawalOperationKey {
        FullWithdrawalOperationKey {
            chain_id: self.chain_id,
            rollup: self.rollup.to_ascii_lowercase(),
            manager: self.manager_addr.to_string().to_ascii_lowercase(),
            depositor: self.depositor_hex.to_ascii_lowercase(),
            channel_id: self.channel_id,
            integrated: self.integrated,
            deposit_amount: self.deposit_amount,
            withdrawal_amount: self.withdrawal_amount,
            erc20_token_index: self.erc20.as_ref().map(|lane| lane.token_index),
            erc20_amount: self.erc20.as_ref().map(|lane| lane.amount),
            erc20_token: self
                .erc20
                .as_ref()
                .map(|lane| lane.token_address.to_ascii_lowercase()),
        }
    }
}

/// The durable operation journal of one full withdrawal and the write-ahead calls made through it.
pub(crate) struct WithdrawLedger {
    dir: PathBuf,
    path: PathBuf,
    journal: FullWithdrawalOperationJournal,
}

impl WithdrawLedger {
    fn execute(
        &mut self,
        plan: &WithdrawPlan,
        step: &str,
        target: &str,
        calldata: &str,
        value: u64,
    ) -> FullWithdrawalCallConfirmation {
        execute_full_withdrawal_call(
            &plan.rpc,
            plan.chain_id,
            &plan.l1_signer,
            &self.path,
            &mut self.journal,
            step,
            target,
            calldata,
            value,
        )
    }

    fn forge_step(
        &mut self,
        plan: &WithdrawPlan,
        journal_step: &str,
        forge_step: &str,
        environment: &[(&str, &str)],
        observation_start_block: u64,
    ) -> FullWithdrawalCallIntent {
        prepare_run_close_full_withdrawal_step(
            &plan.contracts_dir,
            &plan.rpc,
            plan.chain_id,
            &plan.l1_signer,
            &self.path,
            &mut self.journal,
            journal_step,
            forge_step,
            &plan.rollup,
            environment,
            Some(observation_start_block),
        )
    }

    /// Send the journaled call, unless its effect is already on chain without a confirmation of
    /// ours: then adopt the exact finalized event instead of sending a duplicate.
    fn settle(
        &mut self,
        plan: &WithdrawPlan,
        step: &str,
        intent: &FullWithdrawalCallIntent,
        already_effective: bool,
        emitter: &str,
        expectation: FullWithdrawalEventExpectation,
        not_yet_durable: &str,
    ) -> FullWithdrawalCallConfirmation {
        if intent.confirmation.is_none()
            && (intent.external_completion.is_some() || already_effective)
        {
            reconcile_external_full_withdrawal_effect(
                &plan.rpc,
                plan.chain_id,
                &self.path,
                &mut self.journal,
                step,
                emitter,
                &expectation,
            )
            .unwrap_or_else(|| die(not_yet_durable))
        } else {
            self.execute(plan, step, &intent.target, &intent.calldata, intent.value)
        }
    }
}

/// The manifested proof artifacts of the operation and its proof-DA post journal.
pub(crate) struct WithdrawArtifacts {
    persisted: PersistedFullWithdrawalArtifacts,
    proof_da_path: String,
    proof_length: u32,
    lifecycle: serde_json::Value,
    final_state_root: String,
    posts_path: PathBuf,
    posts: ProofDaPostJournal,
}

/// One deposit of the manifested lifecycle (`deposit` or `deposit_erc20`).
struct LifecycleDeposit<'a> {
    recipient: &'a str,
    token_index: u32,
    amount_text: &'a str,
    amount: u64,
    aux_data: &'a str,
}

fn lifecycle_deposit<'a>(lifecycle: &'a serde_json::Value, field: &str) -> LifecycleDeposit<'a> {
    let dep = &lifecycle[field];
    let recipient = dep["recipient"]
        .as_str()
        .unwrap_or_else(|| die(format!("{field}.recipient")));
    let token_index = u32::try_from(
        dep["token_index"]
            .as_u64()
            .unwrap_or_else(|| die(format!("{field}.token_index"))),
    )
    .unwrap_or_else(|_| die(format!("{field}.token_index exceeds u32")));
    let amount_text = dep["amount"]
        .as_str()
        .unwrap_or_else(|| die(format!("{field}.amount")));
    let amount = amount_text
        .parse::<u64>()
        .unwrap_or_else(|error| die(format!("parse {field}.amount: {error}")));
    let aux_data = dep["aux_data"]
        .as_str()
        .unwrap_or_else(|| die(format!("{field}.aux_data")));
    LifecycleDeposit {
        recipient,
        token_index,
        amount_text,
        amount,
        aux_data,
    }
}

pub(crate) struct WithdrawRun {
    plan: WithdrawPlan,
    ledger: WithdrawLedger,
}

impl WithdrawRun {
    pub(crate) fn open(plan: WithdrawPlan) -> Self {
        let (dir, path, journal) = load_or_create_full_withdrawal_operation(plan.operation_key());
        Self {
            plan,
            ledger: WithdrawLedger { dir, path, journal },
        }
    }

    /// Build and manifest the proof set, once. Only a PREPARED operation without any L1 mutation
    /// may invoke the randomized prover. Once these exact bytes are manifested, every restart
    /// loads them from the stable semantic operation slot and proof regeneration is impossible.
    pub(crate) fn ensure_proof_artifacts(&mut self) {
        let (plan, ledger) = (&self.plan, &mut self.ledger);
        if ledger.journal.artifacts.is_some() {
            eprintln!(
                "[withdraw] resuming the exact manifested proof artifacts from {} (no proof regeneration)",
                ledger.dir.display()
            );
            return;
        }
        eprintln!(
            "[withdraw] building channel-withdrawal proof set (channel {}, deposit {}, withdraw {} → \
             manager {}) — HEAVY…",
            plan.channel_id, plan.deposit_amount, plan.withdrawal_amount, plan.manager
        );
        let params = ChannelWithdrawalParams {
            channel_id: plan.channel_id,
            deposit_amount: plan.deposit_amount,
            withdrawal_amount: plan.withdrawal_amount,
            depositor: Some(plan.depositor),
            withdrawal_recipient: Some(plan.manager_addr),
            deposit_salt: plan.deposit_salt,
            erc20_lane: plan.erc20.as_ref().map(|lane| Erc20LaneParams {
                token_index: lane.token_index,
                deposit_amount: lane.amount,
                withdrawal_amount: lane.amount,
                deposit_salt: None,
            }),
            burn_aux_data: None,
            // hunt-2 T1-7: the lifecycle's signing block is sealed for the Rollup this command
            // posts to: the chain id the RPC reports and the Rollup the active settlement
            // binding was verified against while the plan was resolved.
            deployment: intmax3_zkp::common::channel::deployment_digest(
                plan.chain_id,
                Address::from_hex(plan.rollup.trim()).unwrap_or_else(|e| {
                    die(format!("parse rollup address {}: {e:?}", plan.rollup))
                }),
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
        let built = build_channel_withdrawal(&params, plan.cli_members.as_deref())
            .unwrap_or_else(|error| die(format!("build withdrawal: {error}")));

        // PrepareProofDa reads this exact staged MLE file.  No L1 action has happened yet, so a
        // crash anywhere in this preflight may safely rebuild; the manifest below is the boundary
        // after which rebuilding is forbidden.
        let data_dir = plan.contracts_dir.join("test/data");
        fs::write(
            data_dir.join("sepolia_lifecycle_validity_mle.json"),
            &built.validity_mle_json,
        )
        .unwrap_or_else(|error| die(format!("stage validity MLE for proof DA: {error}")));
        let (prepared_proof_path, proof_da) = prepare_validity_proof_da(&plan.contracts_dir);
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
        let mut files: Vec<_> = [
            ("lifecycle.json", &built.lifecycle_json),
            ("lifecycle_validity_mle.json", &built.validity_mle_json),
            ("withdrawal_mle.json", &built.withdrawal_mle_json),
            ("withdrawal_payout.json", &built.payout_json),
        ]
        .into_iter()
        .map(|(name, json)| persist_full_withdrawal_artifact(&ledger.dir, name, json.as_bytes()))
        .collect();
        match (&built.erc20_withdrawal_mle_json, &built.erc20_payout_json) {
            (Some(mle), Some(payout)) => {
                files.push(persist_full_withdrawal_artifact(
                    &ledger.dir,
                    "erc20_withdrawal_mle.json",
                    mle.as_bytes(),
                ));
                files.push(persist_full_withdrawal_artifact(
                    &ledger.dir,
                    "erc20_withdrawal_payout.json",
                    payout.as_bytes(),
                ));
            }
            (None, None) => {}
            _ => die("generated ERC-20 withdrawal artifact pair is incomplete"),
        }
        files.push(persist_full_withdrawal_artifact(
            &ledger.dir,
            PROOF_DA_FILE,
            &proof_da_payload,
        ));
        files.push(persist_full_withdrawal_artifact(
            &ledger.dir,
            PROOF_DA_METADATA_FILE,
            &proof_da_metadata_bytes,
        ));
        ledger.journal.artifacts = Some(FullWithdrawalArtifactManifest {
            files,
            proof_da,
            final_state_root,
            native_withdrawal_nullifier: native_nullifier,
            erc20_withdrawal_nullifier: erc20_nullifier,
        });
        write_private_json_at(&ledger.path, &ledger.journal);
    }

    /// Load the manifested artifacts back, stage them for the forge steps and open the proof-DA
    /// post journal.
    pub(crate) fn load_artifacts(&self) -> WithdrawArtifacts {
        let (plan, ledger) = (&self.plan, &self.ledger);
        let persisted = load_persisted_full_withdrawal_artifacts(
            &ledger.dir,
            ledger
                .journal
                .artifacts
                .as_ref()
                .unwrap_or_else(|| die("withdrawal artifact manifest disappeared")),
        );
        stage_persisted_full_withdrawal_artifacts(&persisted, &plan.contracts_dir);
        let proof_da_path = persisted
            .proof_da_path
            .to_str()
            .unwrap_or_else(|| die("proof-DA output path is not valid UTF-8"))
            .to_string();
        let proof_da = &persisted.proof_da;
        let proof_length = u32::try_from(proof_da.proof_length).unwrap_or_else(|_| {
            die("canonical proof DA payload exceeds the uint32 protocol limit")
        });
        eprintln!(
            "[withdraw] canonical proof DA: {} bytes / {} blob(s) / {}",
            proof_da.proof_length, proof_da.blob_count, proof_da.proof_hash
        );

        let lifecycle: serde_json::Value = serde_json::from_slice(&persisted.lifecycle_json)
            .unwrap_or_else(|e| die(format!("parse lifecycle json: {e}")));
        let final_state_root = lifecycle["final_state_root"]
            .as_str()
            .unwrap_or_else(|| die("final_state_root"))
            .to_string();
        let posts_path = ledger.dir.join("proof-da-posts.json");
        let posts = load_or_create_proof_da_post_journal(
            &posts_path,
            plan.chain_id,
            &plan.rollup,
            &plan.depositor_hex,
            &proof_da.proof_hash,
            proof_length,
            &final_state_root,
            3,
        );
        WithdrawArtifacts {
            persisted,
            proof_da_path,
            proof_length,
            lifecycle,
            final_state_root,
            posts_path,
            posts,
        }
    }

    /// `registerChannel`, one-time per channel: skipped when the exact registration already
    /// exists, so re-runs are idempotent and the close-lifecycle path — where the channel is
    /// already registered — composes.
    pub(crate) fn ensure_channel_registered(&mut self, artifacts: &WithdrawArtifacts) {
        let (plan, ledger) = (&self.plan, &mut self.ledger);
        let (rpc, rollup) = (&plan.rpc, &plan.rollup);
        let channel_id = plan.channel_id;
        let reg = &artifacts.lifecycle["registration"];
        let existing = cast(&[
            "call",
            rollup,
            "channelMemberSetCommitment(uint32)(bytes32)",
            &channel_id.to_string(),
            "--rpc-url",
            rpc,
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
                rpc,
                rollup,
                "channelBpMemberSlot(uint32)(uint8)",
                &[&channel_id.to_string()],
            );
            let observed_bp_pk_g = cast_call(
                rpc,
                rollup,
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
            eprintln!(
                "[withdraw] channel {channel_id} exact registration already exists — reconciled"
            );
            return;
        }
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
        ledger.execute(
            plan,
            "register-channel",
            rollup,
            registration_calldata.trim(),
            0,
        );
        let observed = cast_call(
            rpc,
            rollup,
            "channelMemberSetCommitment(uint32)(bytes32)",
            &[&channel_id.to_string()],
        );
        if !same_hex_value(&observed, &expected_registration_commitment) {
            die(
                "registerChannel receipt finalized but exact member-set commitment read-back failed",
            );
        }
    }

    /// Post lifecycle block `index` (0 registration, 1 deposit, 2 withdrawal) with the proof-DA
    /// blobs. Returns the submission id and the blob sidecars of the post.
    pub(crate) fn post_block(
        &self,
        artifacts: &mut WithdrawArtifacts,
        index: usize,
    ) -> (String, String) {
        let plan = &self.plan;
        post_block_round(
            &plan.rollup,
            &artifacts.lifecycle,
            index,
            &plan.l1_signer,
            &plan.rpc,
            &artifacts.proof_da_path,
            &artifacts.persisted.proof_da_payload,
            &artifacts.persisted.proof_da.proof_hash,
            artifacts.proof_length,
            &artifacts.posts_path,
            &mut artifacts.posts,
            false,
        )
    }

    /// Send one manifested deposit as the depositor and require the canonical `Deposited` event
    /// to match the lifecycle exactly.
    fn send_lifecycle_deposit(
        &mut self,
        deposit: &LifecycleDeposit<'_>,
        step: &str,
        value: u64,
        noun: &str,
        event: &str,
    ) {
        let (plan, ledger) = (&self.plan, &mut self.ledger);
        let calldata = cast(&[
            "calldata",
            "deposit(bytes32,uint32,uint256,bytes32)",
            deposit.recipient,
            &deposit.token_index.to_string(),
            deposit.amount_text,
            deposit.aux_data,
        ]);
        let confirmation = ledger.execute(plan, step, &plan.rollup, calldata.trim(), value);
        let recipient = deposit
            .recipient
            .parse::<Bytes32>()
            .unwrap_or_else(|error| die(format!("parse {noun} recipient: {error}")));
        let observed = fetch_onchain_deposit(
            &plan.rpc,
            &confirmation.transaction_hash,
            &plan.rollup,
            recipient,
            Some(1),
        );
        let expected_aux = deposit
            .aux_data
            .parse::<Bytes32>()
            .unwrap_or_else(|error| die(format!("parse {noun} aux data: {error}")));
        if observed.chain_id != plan.chain_id
            || observed.depositor != plan.depositor
            || observed.token_index != deposit.token_index
            || observed.amount != deposit.amount
            || observed.aux_data != expected_aux
        {
            die(format!(
                "canonical {event} Deposited event differs from the manifested lifecycle"
            ));
        }
        // SECURITY (§10.4 Finding B): capture and PERSIST this hash before doing anything else.
        // It is a real `Deposited` log from this rollup to the channel's own `deposit_recipient`,
        // so it passes every check on the import path; only the backing-deposit guard can refuse
        // it, and the guard can only refuse what it has been told about. The ERC-20 lane's
        // deposit is recorded for the SAME reason as the native one — its value is already spoken
        // for by the withdrawal proof, so importing it into the channel balance would credit
        // value twice against one escrow. In STANDALONE mode there is no backing file to record
        // into (and no import path either, since `cosign-l1-deposit-import` requires the
        // backing).
        if plan.integrated {
            record_backing_deposit_tx(&confirmation.transaction_hash);
        }
    }

    /// The native deposit (P5-B option B: `withdraw` ALWAYS makes the deposit here, between the
    /// registration block and the deposit block — the standalone fold order the withdrawal proof
    /// models. In integrated mode `setup-backing` deliberately deferred the on-chain deposit to
    /// this point, so there is no earlier pending deposit to pollute the registration block. Sent
    /// BY the depositor key (== the proved depositor), escrowing real native into the rollup.)
    pub(crate) fn deposit_native(&mut self, artifacts: &WithdrawArtifacts) {
        let deposit = lifecycle_deposit(&artifacts.lifecycle, "deposit");
        eprintln!(
            "[withdraw] deposit{{value: {}}}(recipient,…) as depositor {}…",
            deposit.amount, self.plan.depositor_hex
        );
        self.send_lifecycle_deposit(
            &deposit,
            "deposit-native",
            deposit.amount,
            "deposit",
            "native",
        );
    }

    /// Multitoken Phase 5b: the ERC-20 lane's deposit — SECOND in the block, matching the proof's
    /// fold order. `deposit()`'s ERC-20 branch pulls via transferFrom (balanceOf-delta checked
    /// on-chain, TM-4), so approve first; no --value.
    pub(crate) fn deposit_erc20(&mut self, artifacts: &WithdrawArtifacts) {
        if self.plan.erc20.is_none() {
            return;
        }
        let deposit = lifecycle_deposit(&artifacts.lifecycle, "deposit_erc20");
        eprintln!(
            "[withdraw] approve + ERC-20 deposit (token {}, amount {}) as depositor {}…",
            deposit.token_index, deposit.amount, self.plan.depositor_hex
        );
        {
            let (plan, ledger) = (&self.plan, &mut self.ledger);
            let lane = plan.erc20.as_ref().expect("ERC-20 lane checked above");
            let approval_calldata = cast(&[
                "calldata",
                "approve(address,uint256)",
                &plan.rollup,
                deposit.amount_text,
            ]);
            ledger.execute(
                plan,
                "approve-erc20-deposit",
                &lane.token_address,
                approval_calldata.trim(),
                0,
            );
        }
        self.send_lifecycle_deposit(&deposit, "deposit-erc20", 0, "ERC-20 deposit", "ERC-20");
    }

    /// Attest the proof DA of the final submission. Attestation and MLE finalization are split:
    /// each call has its own durable intent and canonical finalized receipt; combining the ~22M
    /// KZG opening with the ~11M MLE verification in one transaction exceeds the supported
    /// Ethereum block gas budget.
    pub(crate) fn attest_proof_data(
        &mut self,
        artifacts: &WithdrawArtifacts,
        final_sub: &str,
        final_blob_sidecars: &str,
    ) -> FullWithdrawalCallConfirmation {
        let (plan, ledger) = (&self.plan, &mut self.ledger);
        let (rpc, rollup) = (&plan.rpc, &plan.rollup);
        let proof_hash = &artifacts.persisted.proof_da.proof_hash;
        let proof_length = artifacts.proof_length;
        let final_submission_id = parse_u64_quantity(final_sub, "final submission id");
        let final_post_block = artifacts
            .posts
            .rounds
            .get(2)
            .and_then(|round| round.receipt_block_number)
            .unwrap_or_else(|| die("final proof-DA post has no canonical receipt block"));
        eprintln!("[withdraw] attest proof DA for submission {final_sub}…");
        let intent = ledger.forge_step(
            plan,
            "attest-proof-data",
            "attestProofDataStep()",
            &[
                ("ROLLUP", rollup),
                ("SUB_ID", final_sub),
                ("BLOB_SIDECARS", final_blob_sidecars),
            ],
            final_post_block,
        );
        let (kzg, submission_commitment, proof_already_attested) = proof_data_attestation_state(
            rpc,
            rollup,
            final_submission_id,
            proof_hash,
            proof_length,
            None,
        );
        let confirmation = ledger.settle(
            plan,
            "attest-proof-data",
            &intent,
            proof_already_attested,
            &kzg,
            FullWithdrawalEventExpectation::ProofDataAttested {
                rollup: rollup.clone(),
                submission_id: final_submission_id,
                submission_commitment,
                proof_hash: proof_hash.clone(),
                proof_length,
            },
            "the exact proof-DA attestation is visible but its event is not yet covered by the durable L1 head; retry after finality",
        );
        let (_, _, attested_at_receipt) = proof_data_attestation_state(
            rpc,
            rollup,
            final_submission_id,
            proof_hash,
            proof_length,
            Some(confirmation.block_number),
        );
        if !attested_at_receipt {
            die(
                "canonical proof-DA attestation receipt did not authenticate the manifested proof bytes",
            );
        }
        confirmation
    }

    /// Finalize the final submission against the real validity MLE.
    pub(crate) fn finalize_validity(
        &mut self,
        artifacts: &WithdrawArtifacts,
        final_sub: &str,
        attestation_block: u64,
    ) -> FullWithdrawalCallConfirmation {
        let (plan, ledger) = (&self.plan, &mut self.ledger);
        let (rpc, rollup) = (&plan.rpc, &plan.rollup);
        let final_state_root = &artifacts.final_state_root;
        eprintln!("[withdraw] finalize submission {final_sub} (real validity MLE)…");
        let intent = ledger.forge_step(
            plan,
            "finalize-validity",
            "finalizeStep()",
            &[("ROLLUP", rollup), ("SUB_ID", final_sub)],
            attestation_block,
        );
        let already_finalized = cast_call(rpc, rollup, "isFinalized(uint256)(bool)", &[final_sub])
            .trim()
            .eq_ignore_ascii_case("true");
        let confirmation = ledger.settle(
            plan,
            "finalize-validity",
            &intent,
            already_finalized,
            rollup,
            FullWithdrawalEventExpectation::Finalized {
                submission_id: parse_u64_quantity(final_sub, "final submission id"),
                state_root: final_state_root.clone(),
            },
            "submission is finalized but its exact Finalized event is not yet covered by the durable L1 head; retry after finality",
        );
        if !read_bool_view_at(
            rpc,
            rollup,
            "isFinalized(uint256)",
            final_sub,
            confirmation.block_number,
        ) || !read_bool_view_at(
            rpc,
            rollup,
            "isFinalizedStateRoot(bytes32)",
            final_state_root,
            confirmation.block_number,
        ) {
            die("finalized submission/root canonical receipt-block read-back failed");
        }
        confirmation
    }

    /// The aggregate finalization released every post of this submitter (`finalize` raises the
    /// bond's released count to the finalized post), so none of its bond is locked: take it back.
    /// A journaled withdrawal replays its exact intent after a crash.
    pub(crate) fn withdraw_bond(&mut self) {
        let (plan, ledger) = (&self.plan, &mut self.ledger);
        if let Some(intent) = ledger.journal.calls.get("withdraw-bond").cloned() {
            ledger.execute(
                plan,
                "withdraw-bond",
                &intent.target,
                &intent.calldata,
                intent.value,
            );
            return;
        }
        let depositor_hex = &plan.depositor_hex;
        let bond = cast_call(
            &plan.rpc,
            &plan.rollup,
            "bonds(address)(uint96,uint48,uint48)",
            &[depositor_hex],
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
            ledger.execute(plan, "withdraw-bond", &plan.rollup, calldata.trim(), 0);
        }
    }

    /// One withdrawal lane against the real withdrawal MLE. The forge dry-run only materializes
    /// the exact large calldata; the durable write-ahead intent owns the actual broadcast and
    /// restart reconciliation.
    fn withdraw_lane(
        &mut self,
        payout_json: &[u8],
        payout_file: &str,
        journal_step: &str,
        forge_step: &str,
        finalize_block: u64,
        lane: &str,
        function: &str,
    ) -> (FullWithdrawalCallConfirmation, FullWithdrawalDescriptor) {
        let (plan, ledger) = (&self.plan, &mut self.ledger);
        let (rpc, rollup) = (&plan.rpc, &plan.rollup);
        let descriptor = full_withdrawal_descriptor(payout_json, payout_file);
        let intent = ledger.forge_step(
            plan,
            journal_step,
            forge_step,
            &[("ROLLUP", rollup), ("MANAGER", &plan.manager)],
            finalize_block,
        );
        let nullifier_used = cast_call(
            rpc,
            rollup,
            "withdrawalNullifierUsed(bytes32)(bool)",
            &[&descriptor.nullifier],
        )
        .trim()
        .eq_ignore_ascii_case("true");
        let expectation = if journal_step == "withdraw-native" {
            FullWithdrawalEventExpectation::NativeWithdrawn {
                recipient: descriptor.recipient.clone(),
                amount: descriptor.amount,
                nullifier: descriptor.nullifier.clone(),
                intmax_block_number: descriptor.intmax_block_number,
            }
        } else {
            FullWithdrawalEventExpectation::Erc20Withdrawn {
                recipient: descriptor.recipient.clone(),
                token_index: descriptor.token_index,
                amount: descriptor.amount,
                nullifier: descriptor.nullifier.clone(),
                intmax_block_number: descriptor.intmax_block_number,
            }
        };
        let confirmation = ledger.settle(
            plan,
            journal_step,
            &intent,
            nullifier_used,
            rollup,
            expectation,
            &format!(
                "{lane} withdrawal nullifier is used but its exact event is not yet covered by the durable L1 head"
            ),
        );
        if !read_bool_view_at(
            rpc,
            rollup,
            "withdrawalNullifierUsed(bytes32)",
            &descriptor.nullifier,
            confirmation.finalized_checkpoint.block_number,
        ) {
            die(format!(
                "canonical {function} receipt did not consume the manifested nullifier"
            ));
        }
        (confirmation, descriptor)
    }

    /// `withdrawNative`: credits the manager's pending native balance in the rollup. Returns the
    /// confirmation and the withdrawn amount.
    pub(crate) fn withdraw_native(
        &mut self,
        artifacts: &WithdrawArtifacts,
        finalize_block: u64,
    ) -> (FullWithdrawalCallConfirmation, u64) {
        eprintln!(
            "[withdraw] withdrawNative (real withdrawal MLE) → manager {}…",
            self.plan.manager
        );
        let (confirmation, descriptor) = self.withdraw_lane(
            &artifacts.persisted.payout_json,
            "withdrawal_payout.json",
            "withdraw-native",
            "withdrawNativeStep()",
            finalize_block,
            "native",
            "withdrawNative",
        );
        (confirmation, descriptor.amount)
    }

    /// Multitoken Phase 5b: the ERC-20 lane — `withdrawERC20` (its own chain + the SAME
    /// withdrawal VK) credits `pendingTokenWithdrawals[t][manager]`.
    pub(crate) fn withdraw_erc20(
        &mut self,
        artifacts: &WithdrawArtifacts,
        finalize_block: u64,
    ) -> Option<FullWithdrawalCallConfirmation> {
        let token_index = self.plan.erc20.as_ref()?.token_index;
        eprintln!(
            "[withdraw] withdrawERC20 (real withdrawal MLE, token {token_index}) → manager {}…",
            self.plan.manager
        );
        let (confirmation, _) = self.withdraw_lane(
            artifacts
                .persisted
                .erc20_payout_json
                .as_deref()
                .unwrap_or_else(|| die("ERC-20 lane has no persisted payout artifact")),
            "erc20_withdrawal_payout.json",
            "withdraw-erc20",
            "withdrawErc20Step()",
            finalize_block,
            "ERC-20",
            "withdrawERC20",
        );
        Some(confirmation)
    }

    /// The manager pulls its escrowed credit out of the rollup. The pull is permissionless, so a
    /// zero pending credit is reconciled against the exact pull event instead of re-sent.
    fn pull_manager_credit(
        &mut self,
        step: &str,
        calldata: &str,
        pending_view: &str,
        pending_args: &[&str],
        token_index: u32,
        minimum_amount: u64,
        withdrawal_block: u64,
        lane: &str,
        receipt: &str,
    ) {
        let (plan, ledger) = (&self.plan, &mut self.ledger);
        let (rpc, rollup, manager) = (&plan.rpc, &plan.rollup, &plan.manager);
        let intent = ensure_full_withdrawal_call_intent(
            rpc,
            plan.chain_id,
            &plan.l1_signer,
            &ledger.path,
            &mut ledger.journal,
            step,
            manager,
            calldata.trim(),
            0,
            Some(withdrawal_block),
        );
        let pending = cast_call(
            rpc,
            rollup,
            &format!("{pending_view}(uint256)"),
            pending_args,
        );
        let pending = parse_u64_quantity(
            pending.split_whitespace().next().unwrap_or_default(),
            &format!("manager {lane} pending credit"),
        );
        let confirmation = ledger.settle(
            plan,
            step,
            &intent,
            pending == 0,
            manager,
            FullWithdrawalEventExpectation::ChannelFundsPulled {
                token_index,
                minimum_amount,
            },
            &format!(
                "manager {lane} credit is zero but the exact permissionless pull event is not yet durable"
            ),
        );
        if read_u64_view_at(
            rpc,
            rollup,
            pending_view,
            pending_args,
            confirmation.finalized_checkpoint.block_number,
        ) != 0
        {
            die(format!(
                "manager {lane} pending credit remained after canonical {receipt} receipt"
            ));
        }
    }

    /// `pullChannelFunds()` on the manager.
    pub(crate) fn pull_native(&mut self, native_withdrawal_block: u64, withdrawn_amount: u64) {
        let manager = self.plan.manager.clone();
        eprintln!("[withdraw] pullChannelFunds() on manager {manager}…");
        let calldata = cast(&["calldata", "pullChannelFunds()"]);
        self.pull_manager_credit(
            "manager-pull-native",
            &calldata,
            "pendingWithdrawals(address)",
            &[&manager],
            0,
            withdrawn_amount,
            native_withdrawal_block,
            "native",
            "pullChannelFunds",
        );
    }

    /// `pullChannelTokenFunds(t)` — the ERC-20 mirror (measured balanceOf delta).
    pub(crate) fn pull_erc20(&mut self, erc20_withdrawal: Option<&FullWithdrawalCallConfirmation>) {
        let Some((token_index, amount)) = self
            .plan
            .erc20
            .as_ref()
            .map(|lane| (lane.token_index, lane.amount))
        else {
            return;
        };
        let manager = self.plan.manager.clone();
        eprintln!("[withdraw] pullChannelTokenFunds({token_index}) on manager {manager}…");
        let token_index_text = token_index.to_string();
        let calldata = cast(&[
            "calldata",
            "pullChannelTokenFunds(uint32)",
            &token_index_text,
        ]);
        let withdrawal_block = erc20_withdrawal
            .unwrap_or_else(|| die("ERC-20 pull has no causal withdrawal confirmation"))
            .block_number;
        self.pull_manager_credit(
            "manager-pull-erc20",
            &calldata,
            "pendingTokenWithdrawals(uint32,address)",
            &[&token_index_text, &manager],
            token_index,
            amount,
            withdrawal_block,
            "ERC-20",
            "token pull",
        );
    }

    /// Mark the operation complete in its journal.
    pub(crate) fn complete(&mut self) {
        self.ledger.journal.complete = true;
        write_private_json_at(&self.ledger.path, &self.ledger.journal);
        println!(
            "[withdraw] OK: {} native withdrawn from the rollup into manager {} (now `claim` per \
             member to distribute).",
            self.plan.withdrawal_amount, self.plan.manager
        );
    }
}
