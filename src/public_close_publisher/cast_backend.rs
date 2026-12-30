//! The production backend: `cast` against an L1 RPC endpoint.

use super::*;

pub(super) struct CastCloseBackend {
    pub(super) rpc_url: String,
}

impl CastCloseBackend {
    pub(super) fn new(rpc_url: &str) -> Self {
        Self {
            rpc_url: rpc_url.to_string(),
        }
    }

    pub(super) fn output(&self, args: &[&str], what: &str, maximum: usize) -> Result<String> {
        let mut command = Command::new("cast");
        command.args(args);
        Ok(checked_output(command, what, maximum)?)
    }

    pub(super) fn rpc_block(&self, tag: &str) -> Result<Value> {
        let output = self.output(
            &[
                "rpc",
                "eth_getBlockByNumber",
                tag,
                "false",
                "--rpc-url",
                &self.rpc_url,
            ],
            &format!("read L1 block {tag}"),
            MAX_RPC_JSON_BYTES,
        )?;
        let value: Value = serde_json::from_str(output.trim()).map_err(|error| {
            PublicClosePublisherError::Evidence(format!("parse L1 block {tag}: {error}"))
        })?;
        if !value.is_object() {
            return Err(PublicClosePublisherError::Evidence(format!(
                "L1 block {tag} is null or not an object"
            )));
        }
        Ok(value)
    }

    pub(super) fn parse_block(&self, value: &Value) -> Result<BlockObservation> {
        let string = |name: &str| {
            value.get(name).and_then(Value::as_str).ok_or_else(|| {
                PublicClosePublisherError::Evidence(format!("block has no string {name}"))
            })
        };
        let number = quantity_u64(string("number")?, "block number")
            .map_err(PublicClosePublisherError::Evidence)?;
        let hash = normalize_hex(string("hash")?, 32, "block hash")
            .map_err(PublicClosePublisherError::Evidence)?
            .parse::<Bytes32>()
            .map_err(|error| PublicClosePublisherError::Evidence(format!("block hash: {error}")))?;
        let parent_hash = normalize_hex(string("parentHash")?, 32, "block parentHash")
            .map_err(PublicClosePublisherError::Evidence)?
            .parse::<Bytes32>()
            .map_err(|error| {
                PublicClosePublisherError::Evidence(format!("block parent hash: {error}"))
            })?;
        let timestamp = quantity_u64(string("timestamp")?, "block timestamp")
            .map_err(PublicClosePublisherError::Evidence)?;
        Ok(BlockObservation {
            number,
            hash,
            parent_hash,
            timestamp,
        })
    }

    pub(super) fn call_raw(
        &self,
        target: &str,
        calldata: &str,
        block_number: u64,
    ) -> Result<Vec<u8>> {
        let block = format!("0x{block_number:x}");
        let output = self.output(
            &[
                "call",
                target,
                "--data",
                calldata,
                "--block",
                &block,
                "--rpc-url",
                &self.rpc_url,
            ],
            "read pinned contract view",
            MAX_RPC_JSON_BYTES,
        )?;
        decode_hex(output.trim(), None, "eth_call result")
            .map_err(PublicClosePublisherError::Evidence)
    }

    pub(super) fn noarg(
        &self,
        target: &str,
        signature: &str,
        block_number: u64,
    ) -> Result<Vec<u8>> {
        self.call_raw(target, &selector(signature), block_number)
    }

    pub(super) fn one_uint(
        &self,
        target: &str,
        name: &str,
        bits: usize,
        value: u64,
        block_number: u64,
    ) -> Result<Vec<u8>> {
        let kind = AbiKind::Uint(bits);
        let value = Value::String(value.to_string());
        let calldata = encode_function(name, &[(&kind, &value, "argument")])
            .map_err(PublicClosePublisherError::Evidence)?;
        self.call_raw(target, &calldata, block_number)
    }

    pub(super) fn one_bytes32(
        &self,
        target: &str,
        name: &str,
        value: &str,
        block_number: u64,
    ) -> Result<Vec<u8>> {
        let kind = AbiKind::FixedBytes(32);
        let value = Value::String(value.to_string());
        let calldata = encode_function(name, &[(&kind, &value, "argument")])
            .map_err(PublicClosePublisherError::Evidence)?;
        self.call_raw(target, &calldata, block_number)
    }

    pub(super) fn one_word(
        &self,
        target: &str,
        signature: &str,
        block_number: u64,
    ) -> Result<[u8; 32]> {
        let raw = self.noarg(target, signature, block_number)?;
        if raw.len() != 32 {
            return Err(PublicClosePublisherError::Evidence(format!(
                "{signature} returned {} bytes; expected one ABI word",
                raw.len()
            )));
        }
        Ok(raw.try_into().expect("length checked"))
    }

    pub(super) fn runtime_code_hash(&self, address: &str, block_number: u64) -> Result<String> {
        let block = format!("0x{block_number:x}");
        let output = self.output(
            &[
                "code",
                address,
                "--block",
                &block,
                "--rpc-url",
                &self.rpc_url,
            ],
            "read deployed runtime code",
            MAX_RPC_JSON_BYTES,
        )?;
        let bytes = decode_hex(output.trim(), None, "runtime code")
            .map_err(PublicClosePublisherError::Evidence)?;
        if bytes.is_empty() {
            return Err(PublicClosePublisherError::Deployment(format!(
                "no runtime code at {address}"
            )));
        }
        Ok(keccak_hex(&bytes))
    }

    pub(super) fn observe_mle_verifier(
        &self,
        adapter: &str,
        block_number: u64,
    ) -> Result<ObservedMleVerifier> {
        let core = word_address(
            &self.one_word(adapter, "core()", block_number)?,
            "MLE adapter.core",
        )?;
        let protocol_first =
            word_bytes32(&self.one_word(&core, "whirProtocolIdFirst()", block_number)?);
        let protocol_second =
            word_bytes32(&self.one_word(&core, "whirProtocolIdSecond()", block_number)?);
        Ok(ObservedMleVerifier {
            adapter: adapter.to_ascii_lowercase(),
            adapter_runtime_code_hash: self.runtime_code_hash(adapter, block_number)?,
            core: core.clone(),
            core_runtime_code_hash: self.runtime_code_hash(&core, block_number)?,
            verification_config_digest: word_bytes32(&self.one_word(
                &core,
                "verificationConfigDigest()",
                block_number,
            )?),
            circuit_config_digest: word_bytes32(&self.one_word(
                &core,
                "circuitConfigDigest()",
                block_number,
            )?),
            whir_parameters_digest: word_bytes32(&self.one_word(
                &core,
                "whirParametersDigest()",
                block_number,
            )?),
            whir_protocol_id: format!(
                "0x{}{}",
                protocol_first.trim_start_matches("0x"),
                protocol_second.trim_start_matches("0x")
            ),
            whir_session_id: word_bytes32(&self.one_word(
                &core,
                "whirSessionId()",
                block_number,
            )?),
            adapter_allowed_chain_id: word_uint(
                &self.one_word(adapter, "allowedChainId()", block_number)?,
                8,
                "MLE adapter allowedChainId",
            )?,
            core_allowed_chain_id: word_uint(
                &self.one_word(&core, "allowedChainId()", block_number)?,
                8,
                "MLE core allowedChainId",
            )?,
        })
    }
}

pub(super) fn word_bool(word: &[u8; 32], what: &str) -> Result<bool> {
    if word[..31] != [0u8; 31] || word[31] > 1 {
        return Err(PublicClosePublisherError::Evidence(format!(
            "{what} is not a canonical ABI bool"
        )));
    }
    Ok(word[31] == 1)
}

pub(super) fn word_uint(word: &[u8; 32], bytes: usize, what: &str) -> Result<u64> {
    if bytes == 0 || bytes > 8 || word[..32 - bytes] != vec![0u8; 32 - bytes] {
        return Err(PublicClosePublisherError::Evidence(format!(
            "{what} is not a canonical uint{}",
            bytes * 8
        )));
    }
    let mut tail = [0u8; 8];
    tail[8 - bytes..].copy_from_slice(&word[32 - bytes..]);
    Ok(u64::from_be_bytes(tail))
}

pub(super) fn word_address(word: &[u8; 32], what: &str) -> Result<String> {
    if word[..12] != [0u8; 12] || word[12..] == [0u8; 20] {
        return Err(PublicClosePublisherError::Evidence(format!(
            "{what} is not a nonzero ABI address"
        )));
    }
    Ok(format!("0x{}", hex::encode(&word[12..])))
}

pub(super) fn word_bytes32(word: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(word))
}

pub(super) fn decode_words(raw: &[u8], expected: usize, what: &str) -> Result<Vec<[u8; 32]>> {
    if raw.len() != expected * 32 {
        return Err(PublicClosePublisherError::Evidence(format!(
            "{what} returned {} ABI words; expected {expected}",
            raw.len() / 32
        )));
    }
    Ok(raw
        .chunks_exact(32)
        .map(|word| word.try_into().expect("chunk size"))
        .collect())
}

pub(super) fn decode_signed_transaction(raw: &str) -> Result<Value> {
    let raw = raw.trim();
    if raw.len() < 4
        || raw.len() > MAX_RAW_TRANSACTION_CHARS
        || !raw.starts_with("0x")
        || !raw[2..].bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(PublicClosePublisherError::Evidence(
            "signed transaction is malformed or oversized".into(),
        ));
    }
    let mut child = Command::new("cast")
        .args(["decode-transaction", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            PublicClosePublisherError::Command(format!("start cast decode-transaction: {error}"))
        })?;
    child
        .stdin
        .take()
        .ok_or_else(|| PublicClosePublisherError::Command("decoder stdin missing".into()))?
        .write_all(raw.as_bytes())
        .map_err(|error| {
            PublicClosePublisherError::Command(format!("write decoder stdin: {error}"))
        })?;
    let output = child.wait_with_output().map_err(|error| {
        PublicClosePublisherError::Command(format!("wait for transaction decoder: {error}"))
    })?;
    if !output.status.success() || output.stdout.len() > MAX_RPC_JSON_BYTES {
        return Err(PublicClosePublisherError::Evidence(format!(
            "cast rejected signed transaction: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    serde_json::from_slice(&output.stdout).map_err(|error| {
        PublicClosePublisherError::Evidence(format!("parse decoded transaction: {error}"))
    })
}

pub(super) fn validate_decoded_transaction(
    decoded: &Value,
    chain_id: u64,
    signer: &str,
    target: &str,
    calldata: &str,
) -> Result<(String, u64)> {
    l1_publisher_common::validate_decoded_transaction(decoded, chain_id, signer, target, calldata)
        .map_err(PublicClosePublisherError::Evidence)
}

impl ClosePublisherBackend for CastCloseBackend {
    fn chain_id(&mut self) -> Result<u64> {
        let output = self.output(
            &["chain-id", "--rpc-url", &self.rpc_url],
            "read L1 chain id",
            4096,
        )?;
        quantity_u64(output.trim(), "L1 chain id").map_err(PublicClosePublisherError::Evidence)
    }

    fn signer_address(&mut self, account: &str) -> Result<String> {
        let output = self.output(
            &["wallet", "address", "--account", account],
            "resolve encrypted-keystore signer",
            4096,
        )?;
        normalize_hex(output.trim(), 20, "signer address")
            .map_err(PublicClosePublisherError::Command)
    }

    fn durable_checkpoint(
        &mut self,
        allow_unfinalized_devnet: bool,
    ) -> Result<L1FinalizedCheckpoint> {
        let chain_id = self.chain_id()?;
        let (block, source) = match self.rpc_block("finalized") {
            Ok(block) => (block, L1FinalitySource::RpcFinalized),
            Err(error) if chain_id == ANVIL_CHAIN_ID && allow_unfinalized_devnet => {
                let _ = error;
                (self.rpc_block("latest")?, L1FinalitySource::DevnetLatest)
            }
            Err(error) => return Err(error),
        };
        let block = self.parse_block(&block)?;
        let checkpoint = L1FinalizedCheckpoint {
            chain_id,
            block_number: block.number,
            block_hash: block.hash,
            parent_hash: block.parent_hash,
            source,
        };
        checkpoint
            .validate()
            .map_err(PublicClosePublisherError::Evidence)?;
        Ok(checkpoint)
    }

    fn block_at(&mut self, number: u64, _source: L1FinalitySource) -> Result<BlockObservation> {
        self.parse_block(&self.rpc_block(&format!("0x{number:x}"))?)
    }

    fn observe_deployment(
        &mut self,
        manifest: &DeploymentManifest,
        prepared: &PreparedClose,
        block_number: u64,
    ) -> Result<ObservedDeployment> {
        let attestation = backing_attestation_identity(prepared, manifest)?;
        let manager_registry = word_address(
            &self.one_word(&manifest.manager, "registry()", block_number)?,
            "manager.registry",
        )?;
        let manager_verifier = word_address(
            &self.one_word(&manifest.manager, "verifier()", block_number)?,
            "manager.verifier",
        )?;
        let manager_close_funding_materializer = word_address(
            &self.one_word(
                &manifest.manager,
                "closeFundingMaterializer()",
                block_number,
            )?,
            "manager.closeFundingMaterializer",
        )?;
        let materializer_rollup = word_address(
            &self.one_word(
                &manifest.close_funding_materializer,
                "rollup()",
                block_number,
            )?,
            "materializer.rollup",
        )?;
        let backing_mle_verifier = word_address(
            &self.one_word(
                &manifest.close_funding_materializer,
                "backingMleVerifier()",
                block_number,
            )?,
            "materializer.backingMleVerifier",
        )?;
        let channel_word = self.one_word(&manifest.manager, "channelId()", block_number)?;
        if channel_word[4..] != [0u8; 28] {
            return Err(PublicClosePublisherError::Evidence(
                "manager.channelId is not canonical bytes4".into(),
            ));
        }
        let channel_id = u32::from_be_bytes(channel_word[..4].try_into().expect("four bytes"));
        let materializer_manager_of_channel = word_address(
            &decode_words(
                &self.one_uint(
                    &manifest.close_funding_materializer,
                    "managerOfChannel",
                    32,
                    u64::from(channel_id),
                    block_number,
                )?,
                1,
                "materializer.managerOfChannel",
            )?[0],
            "materializer.managerOfChannel",
        )?;
        let close_mle_verifier = word_address(
            &self.one_word(
                &manifest.settlement_verifier,
                "closeMleVerifier()",
                block_number,
            )?,
            "settlementVerifier.closeMleVerifier",
        )?;
        let signed_head_backing_processed_send_plus_one = word_uint(
            &decode_words(
                &self.one_bytes32(
                    &manifest.close_funding_materializer,
                    "signedHeadBackingProcessedSendPlusOne",
                    &attestation.statement_key,
                    block_number,
                )?,
                1,
                "materializer.signedHeadBackingProcessedSendPlusOne",
            )?[0],
            8,
            "materializer.signedHeadBackingProcessedSendPlusOne",
        )?;
        let exact_backing_proof_attested = word_bool(
            &decode_words(
                &self.one_bytes32(
                    &manifest.close_funding_materializer,
                    "attestedBackingProof",
                    &attestation.proof_id,
                    block_number,
                )?,
                1,
                "materializer.attestedBackingProof",
            )?[0],
            "materializer.attestedBackingProof",
        )?;
        let address_kind = AbiKind::Address;
        let channel_kind = AbiKind::Uint(32);
        let digest_kind = AbiKind::FixedBytes(32);
        let bool_kind = AbiKind::Bool;
        let manager_value = Value::String(manifest.manager.clone());
        let channel_value = Value::String(prepared.channel_id.to_string());
        let settled_value = Value::String(prepared.expected.final_settled_tx_chain.clone());
        let funds_value = Value::String(prepared.expected.token_funds_digest.clone());
        let require_current = Value::Bool(true);
        let current_calldata = encode_function(
            "hasSignedHeadBacking",
            &[
                (&address_kind, &manager_value, "manager"),
                (&channel_kind, &channel_value, "channelId"),
                (&digest_kind, &settled_value, "settledTxChain"),
                (&digest_kind, &funds_value, "tokenFundsDigest"),
                (&bool_kind, &require_current, "requireCurrent"),
            ],
        )
        .map_err(PublicClosePublisherError::Evidence)?;
        let signed_head_backing_current = word_bool(
            &decode_words(
                &self.call_raw(
                    &manifest.close_funding_materializer,
                    &current_calldata,
                    block_number,
                )?,
                1,
                "materializer.hasSignedHeadBacking",
            )?[0],
            "materializer.hasSignedHeadBacking",
        )?;
        let withdrawal_claim_mle_verifier = word_address(
            &self.one_word(
                &manifest.settlement_verifier,
                "withdrawalClaimMleVerifier()",
                block_number,
            )?,
            "settlementVerifier.withdrawalClaimMleVerifier",
        )?;
        let post_close_claim_mle_verifier = word_address(
            &self.one_word(
                &manifest.settlement_verifier,
                "postCloseClaimMleVerifier()",
                block_number,
            )?,
            "settlementVerifier.postCloseClaimMleVerifier",
        )?;
        let cancel_close_mle_verifier = word_address(
            &self.one_word(
                &manifest.settlement_verifier,
                "cancelCloseMleVerifier()",
                block_number,
            )?,
            "settlementVerifier.cancelCloseMleVerifier",
        )?;
        Ok(ObservedDeployment {
            rollup_runtime_code_hash: self.runtime_code_hash(&manifest.rollup, block_number)?,
            manager_runtime_code_hash: self.runtime_code_hash(&manifest.manager, block_number)?,
            close_funding_materializer_runtime_code_hash: self
                .runtime_code_hash(&manifest.close_funding_materializer, block_number)?,
            settlement_verifier_runtime_code_hash: self
                .runtime_code_hash(&manifest.settlement_verifier, block_number)?,
            manager_registry,
            manager_verifier,
            manager_close_funding_materializer,
            materializer_rollup,
            materializer_manager_of_channel,
            materializer_frozen_generation: word_uint(
                &decode_words(
                    &self.one_uint(
                        &manifest.close_funding_materializer,
                        "frozenGeneration",
                        32,
                        u64::from(channel_id),
                        block_number,
                    )?,
                    1,
                    "materializer.frozenGeneration",
                )?[0],
                8,
                "materializer.frozenGeneration",
            )?,
            materializer_last_posted_block: word_uint(
                &decode_words(
                    &self.one_uint(
                        &manifest.close_funding_materializer,
                        "lastPostedBlock",
                        32,
                        u64::from(channel_id),
                        block_number,
                    )?,
                    1,
                    "materializer.lastPostedBlock",
                )?[0],
                8,
                "materializer.lastPostedBlock",
            )?,
            signed_head_backing_processed_send_plus_one,
            exact_backing_proof_attested,
            signed_head_backing_current,
            materialized_channel_exit: word_bytes32(
                &decode_words(
                    &self.one_uint(
                        &manifest.close_funding_materializer,
                        "materializedChannelExit",
                        32,
                        u64::from(channel_id),
                        block_number,
                    )?,
                    1,
                    "materializer.materializedChannelExit",
                )?[0],
            ),
            rollup_latest_finalized_block_number: word_uint(
                &self.one_word(
                    &manifest.rollup,
                    "latestFinalizedBlockNumber()",
                    block_number,
                )?,
                8,
                "rollup.latestFinalizedBlockNumber",
            )?,
            backing_root_finalized: word_bool(
                &decode_words(
                    &self.one_bytes32(
                        &manifest.rollup,
                        "isFinalizedStateRoot",
                        &prepared
                            .backing_public_inputs
                            .finalized_extended_state_commitment
                            .to_string(),
                        block_number,
                    )?,
                    1,
                    "rollup.isFinalizedStateRoot",
                )?[0],
                "rollup.isFinalizedStateRoot",
            )?,
            // Immunefi #104962: read only for a posted-head close (nonzero block number).
            posted_head_finalized: if prepared.expected.snapshot_medium_block_number == 0 {
                false
            } else {
                let block_kind = AbiKind::Uint(64);
                let digest_kind = AbiKind::FixedBytes(32);
                let posted_block =
                    Value::String(prepared.expected.snapshot_medium_block_number.to_string());
                let digest = Value::String(prepared.expected.final_channel_state_digest.clone());
                let calldata = encode_function(
                    "isFinalizedPostedHead",
                    &[
                        (&block_kind, &posted_block, "postedBlockNumber"),
                        (&digest_kind, &digest, "digest"),
                    ],
                )
                .map_err(PublicClosePublisherError::Evidence)?;
                word_bool(
                    &decode_words(
                        &self.call_raw(&manifest.rollup, &calldata, block_number)?,
                        1,
                        "rollup.isFinalizedPostedHead",
                    )?[0],
                    "rollup.isFinalizedPostedHead",
                )?
            },
            channel_fund_root_finalized: word_bool(
                &decode_words(
                    &self.one_bytes32(
                        &manifest.rollup,
                        "isFinalizedStateRoot",
                        &prepared.expected.channel_fund_intmax_state_root,
                        block_number,
                    )?,
                    1,
                    "rollup.isFinalizedStateRoot(signed fund root)",
                )?[0],
                "rollup.isFinalizedStateRoot(signed fund root)",
            )?,
            close_mle: self.observe_mle_verifier(&close_mle_verifier, block_number)?,
            withdrawal_claim_mle: self
                .observe_mle_verifier(&withdrawal_claim_mle_verifier, block_number)?,
            post_close_claim_mle: self
                .observe_mle_verifier(&post_close_claim_mle_verifier, block_number)?,
            cancel_close_mle: self
                .observe_mle_verifier(&cancel_close_mle_verifier, block_number)?,
            backing_mle: self.observe_mle_verifier(&backing_mle_verifier, block_number)?,
            manager_channel_id: channel_id,
            challenge_period: word_uint(
                &self.one_word(&manifest.manager, "challengePeriod()", block_number)?,
                8,
                "manager.challengePeriod",
            )?,
            registered_member_set_commitment: word_bytes32(&self.one_word(
                &manifest.manager,
                "registeredMemberSetCommitment()",
                block_number,
            )?),
            active_member_count: u8::try_from(word_uint(
                &self.one_word(&manifest.manager, "activeMemberCount()", block_number)?,
                1,
                "manager.activeMemberCount",
            )?)
            .expect("one-byte bound"),
            active_delegate_count: u32::try_from(word_uint(
                &self.one_word(&manifest.manager, "activeDelegateCount()", block_number)?,
                4,
                "manager.activeDelegateCount",
            )?)
            .expect("four-byte bound"),
        })
    }

    fn observe_manager(&mut self, manager: &str, block_number: u64) -> Result<ManagerObservation> {
        let status = u8::try_from(word_uint(
            &self.one_word(manager, "channelStatus()", block_number)?,
            1,
            "manager.channelStatus",
        )?)
        .expect("one-byte bound");
        let current_close_freeze_nonce = word_uint(
            &self.one_word(manager, "currentCloseFreezeNonce()", block_number)?,
            8,
            "manager.currentCloseFreezeNonce",
        )?;
        let close_request_generation = word_uint(
            &self.one_word(manager, "closeRequestGeneration()", block_number)?,
            8,
            "manager.closeRequestGeneration",
        )?;
        let close_requested_at = word_uint(
            &self.one_word(manager, "closeRequestedAt()", block_number)?,
            8,
            "manager.closeRequestedAt",
        )?;
        let close_challenge_horizon = word_uint(
            &self.one_word(manager, "closeChallengeHorizon()", block_number)?,
            8,
            "manager.closeChallengeHorizon",
        )?;
        let close_thaw_until = word_uint(
            &self.one_word(manager, "closeThawUntil()", block_number)?,
            8,
            "manager.closeThawUntil",
        )?;
        let raw_pending = self.noarg(manager, "getPendingClose()", block_number)?;
        let words = decode_words(&raw_pending, 37, "getPendingClose")?;
        let active = word_bool(&words[0], "pendingClose.active")?;
        let pending_close_cancelled_once = if active {
            // Word 6 of `getPendingClose()` is `closeIntentDigest` (decoded again below).
            let raw = self.one_bytes32(
                manager,
                "cancelledCloseIntent",
                &word_bytes32(&words[6]),
                block_number,
            )?;
            let word: [u8; 32] = raw.try_into().map_err(|_| {
                PublicClosePublisherError::Evidence(
                    "cancelledCloseIntent(bytes32) did not return one ABI word".into(),
                )
            })?;
            word_bool(&word, "manager.cancelledCloseIntent")?
        } else {
            false
        };
        // Hunt-2 T1-1: the Manager's own `_pendingCloseBacking`, re-read from the same pinned
        // block. The token-funds digest is the verifier's recompute over the stored vectors
        // (words 19..=28 registry, 29 count, 9..=18 amounts of `getPendingClose()`), and the
        // materializer answers for (manager, channel, settled chain = word 35, digest).
        let pending_close_backing_current = if active {
            let verifier = word_address(
                &self.one_word(manager, "verifier()", block_number)?,
                "manager.verifier",
            )?;
            let materializer = word_address(
                &self.one_word(manager, "closeFundingMaterializer()", block_number)?,
                "manager.closeFundingMaterializer",
            )?;
            let mut digest_call = selector("tokenFundsDigest(uint32[10],uint8,uint256[10])");
            for word in words[19..=29].iter().chain(words[9..=18].iter()) {
                digest_call.push_str(&hex::encode(word));
            }
            let digest = self.call_raw(&verifier, &digest_call, block_number)?;
            if digest.len() != 32 {
                return Err(PublicClosePublisherError::Evidence(
                    "tokenFundsDigest did not return one ABI word".into(),
                ));
            }
            // `channelId()` is a left-aligned bytes4; the materializer takes it as a uint32.
            let channel_word = self.one_word(manager, "channelId()", block_number)?;
            let mut channel_uint = [0u8; 32];
            channel_uint[28..].copy_from_slice(&channel_word[..4]);
            let mut manager_word = [0u8; 32];
            manager_word[12..].copy_from_slice(
                &decode_hex(manager, Some(20), "manager address")
                    .map_err(PublicClosePublisherError::Evidence)?,
            );
            let mut current_flag = [0u8; 32];
            current_flag[31] = 1;
            let mut backing_call =
                selector("hasSignedHeadBacking(address,uint32,bytes32,bytes32,bool)");
            for word in [&manager_word, &channel_uint, &words[35]] {
                backing_call.push_str(&hex::encode(word));
            }
            backing_call.push_str(&hex::encode(&digest));
            backing_call.push_str(&hex::encode(current_flag));
            let raw = self.call_raw(&materializer, &backing_call, block_number)?;
            let word: [u8; 32] = raw.try_into().map_err(|_| {
                PublicClosePublisherError::Evidence(
                    "hasSignedHeadBacking did not return one ABI word".into(),
                )
            })?;
            Some(word_bool(&word, "materializer.hasSignedHeadBacking")?)
        } else {
            None
        };
        let pending = if active {
            let mut cursor = 1usize;
            let next_u64 = |cursor: &mut usize, what: &str| -> Result<u64> {
                let value = word_uint(&words[*cursor], 8, what)?;
                *cursor += 1;
                Ok(value)
            };
            let close_nonce = next_u64(&mut cursor, "pending.closeNonce")?;
            let final_epoch = next_u64(&mut cursor, "pending.finalEpoch")?;
            let final_small_block_number = next_u64(&mut cursor, "pending.finalSmallBlockNumber")?;
            let close_freeze_nonce = next_u64(&mut cursor, "pending.closeFreezeNonce")?;
            let challenge_deadline = next_u64(&mut cursor, "pending.challengeDeadline")?;
            let close_intent_digest = word_bytes32(&words[cursor]);
            cursor += 1;
            let final_channel_state_digest = word_bytes32(&words[cursor]);
            cursor += 1;
            let final_balance_state_h1 = word_bytes32(&words[cursor]);
            cursor += 1;
            let mut channel_fund_amounts: [String; 10] = std::array::from_fn(|_| String::new());
            for amount in &mut channel_fund_amounts {
                *amount = BigUint::from_bytes_be(&words[cursor]).to_string();
                cursor += 1;
            }
            let mut token_registry = [0u32; 10];
            for token in &mut token_registry {
                *token = u32::try_from(word_uint(&words[cursor], 4, "pending.tokenRegistry")?)
                    .expect("four-byte bound");
                cursor += 1;
            }
            let token_count = u8::try_from(word_uint(&words[cursor], 1, "pending.tokenCount")?)
                .expect("one-byte bound");
            cursor += 1;
            let channel_fund_intmax_state_root = word_bytes32(&words[cursor]);
            cursor += 1;
            let burn_tx_hash = word_bytes32(&words[cursor]);
            cursor += 1;
            let close_withdrawal_digest = word_bytes32(&words[cursor]);
            cursor += 1;
            let snapshot_medium_block_number =
                next_u64(&mut cursor, "pending.snapshotMediumBlockNumber")?;
            let final_state_version = next_u64(&mut cursor, "pending.finalStateVersion")?;
            let final_settled_tx_chain = word_bytes32(&words[cursor]);
            cursor += 1;
            let final_settled_tx_accumulator_root = word_bytes32(&words[cursor]);
            cursor += 1;
            debug_assert_eq!(cursor, 37);
            Some(ObservedPendingClose {
                active,
                close_nonce,
                final_epoch,
                final_small_block_number,
                close_freeze_nonce,
                challenge_deadline,
                close_intent_digest,
                final_channel_state_digest,
                final_balance_state_h1,
                channel_fund_amounts,
                token_registry,
                token_count,
                channel_fund_intmax_state_root,
                burn_tx_hash,
                close_withdrawal_digest,
                snapshot_medium_block_number,
                final_state_version,
                final_settled_tx_chain,
                final_settled_tx_accumulator_root,
            })
        } else {
            None
        };
        let block = self.parse_block(&self.rpc_block(&format!("0x{block_number:x}"))?)?;
        let finalized = if status == 2 {
            let get_bytes = |backend: &Self, signature: &str| -> Result<String> {
                Ok(word_bytes32(&backend.one_word(
                    manager,
                    signature,
                    block_number,
                )?))
            };
            let mut token_registry = [0u32; 10];
            for (index, token) in token_registry.iter_mut().enumerate() {
                let raw = self.one_uint(
                    manager,
                    "finalizedTokenRegistry",
                    256,
                    index as u64,
                    block_number,
                )?;
                let word = decode_words(&raw, 1, "finalizedTokenRegistry")?[0];
                *token = u32::try_from(word_uint(&word, 4, "finalizedTokenRegistry")?)
                    .expect("four-byte bound");
            }
            let token_count = u8::try_from(word_uint(
                &self.one_word(manager, "finalizedTokenCount()", block_number)?,
                1,
                "finalizedTokenCount",
            )?)
            .expect("one-byte bound");
            if token_count == 0 || token_count > 10 {
                return Err(PublicClosePublisherError::Evidence(format!(
                    "finalizedTokenCount {token_count} is outside 1..=10"
                )));
            }
            let mut finalized_fund_caps: [String; 10] = std::array::from_fn(|_| "0".to_string());
            for index in 0..usize::from(token_count) {
                let base_token = u64::from(token_registry[index]);
                let raw_cap = self.one_uint(
                    manager,
                    "finalizedChannelFundAmount",
                    32,
                    base_token,
                    block_number,
                )?;
                finalized_fund_caps[index] = BigUint::from_bytes_be(
                    &decode_words(&raw_cap, 1, "finalizedChannelFundAmount")?[0],
                )
                .to_string();
            }
            Some(ObservedFinalizedClose {
                close_intent_digest: get_bytes(self, "finalizedCloseIntentDigest()")?,
                final_channel_state_digest: get_bytes(self, "finalizedChannelStateDigest()")?,
                final_balance_state_h1: get_bytes(self, "finalizedBalanceStateH1()")?,
                burn_tx_hash: get_bytes(self, "finalizedBurnTxHash()")?,
                close_withdrawal_digest: get_bytes(self, "finalizedCloseWithdrawalDigest()")?,
                channel_fund_intmax_state_root: get_bytes(
                    self,
                    "finalizedChannelFundIntmaxStateRoot()",
                )?,
                final_settled_tx_chain: get_bytes(self, "finalizedSettledTxChain()")?,
                final_settled_tx_accumulator_root: get_bytes(
                    self,
                    "finalizedSettledTxAccumulatorRoot()",
                )?,
                final_epoch: word_uint(
                    &self.one_word(manager, "finalizedEpoch()", block_number)?,
                    8,
                    "finalizedEpoch",
                )?,
                final_small_block_number: word_uint(
                    &self.one_word(manager, "finalizedSmallBlockNumber()", block_number)?,
                    8,
                    "finalizedSmallBlockNumber",
                )?,
                final_state_version: word_uint(
                    &self.one_word(manager, "finalizedStateVersion()", block_number)?,
                    8,
                    "finalizedStateVersion",
                )?,
                token_registry,
                token_count,
                finalized_fund_caps,
            })
        } else {
            None
        };
        Ok(ManagerObservation {
            status,
            current_close_freeze_nonce,
            close_request_generation,
            close_requested_at,
            close_challenge_horizon,
            close_thaw_until,
            pending_close_cancelled_once,
            pending_close_backing_current,
            block_timestamp: block.timestamp,
            pending,
            finalized,
        })
    }

    fn sign_transaction(
        &mut self,
        account: &str,
        chain_id: u64,
        signer: &str,
        target: &str,
        calldata: &str,
    ) -> Result<SignedTransaction> {
        // An attestation carries its proof in calldata (~260,000 hex characters), over Linux's
        // 131,071-byte argument limit: `cast mktx <target> <calldata>` cannot start there. The
        // transaction is built and checked in `l1_raw_transaction`; cast signs only its digest.
        let data = decode_hex(calldata, None, "close calldata")
            .map_err(PublicClosePublisherError::Evidence)?;
        let signed = crate::l1_raw_transaction::sign_call(
            &self.rpc_url,
            &crate::l1_raw_transaction::CallTransaction {
                chain_id,
                from: signer,
                to: target,
                value: 0,
                data: &data,
                nonce: None,
                gas_limit_floor: None,
            },
            &|command| {
                command.args(["--account", account]);
            },
        )
        .map_err(|error| {
            PublicClosePublisherError::Command(format!("sign close transaction: {error}"))
        })?;
        if signed.raw.len() > MAX_RAW_TRANSACTION_CHARS {
            return Err(PublicClosePublisherError::Command(format!(
                "signed close transaction exceeds {MAX_RAW_TRANSACTION_CHARS} characters"
            )));
        }
        self.inspect_signed_transaction(&signed.raw, chain_id, signer, target, calldata)
    }

    fn inspect_signed_transaction(
        &mut self,
        raw: &str,
        chain_id: u64,
        signer: &str,
        target: &str,
        calldata: &str,
    ) -> Result<SignedTransaction> {
        let decoded = decode_signed_transaction(raw)?;
        let (transaction_hash, nonce) =
            validate_decoded_transaction(&decoded, chain_id, signer, target, calldata)?;
        let calldata_bytes = decode_hex(calldata, None, "signed calldata")
            .map_err(PublicClosePublisherError::Evidence)?;
        Ok(SignedTransaction {
            target: target.to_ascii_lowercase(),
            calldata_hash: keccak_hex(&calldata_bytes),
            nonce,
            raw_signed_transaction: raw.trim().to_string(),
            transaction_hash,
        })
    }

    fn transaction_known(&mut self, transaction_hash: &str) -> Result<bool> {
        let output = self.output(
            &[
                "rpc",
                "eth_getTransactionByHash",
                transaction_hash,
                "--rpc-url",
                &self.rpc_url,
            ],
            "query transaction hash",
            MAX_RPC_JSON_BYTES,
        )?;
        let value: Value = serde_json::from_str(output.trim()).map_err(|error| {
            PublicClosePublisherError::Evidence(format!("parse transaction lookup: {error}"))
        })?;
        Ok(!value.is_null())
    }

    fn account_nonce(&mut self, signer: &str) -> Result<u64> {
        let output = self.output(
            &[
                "nonce",
                signer,
                "--block",
                "latest",
                "--rpc-url",
                &self.rpc_url,
            ],
            "read signer nonce",
            4096,
        )?;
        quantity_u64(output.trim(), "signer nonce").map_err(PublicClosePublisherError::Evidence)
    }

    fn publish_raw(&mut self, raw: &str) -> Result<String> {
        // On stdin, not argv: Linux refuses any single argument over 131,071 bytes.
        crate::l1_raw_transaction::send_raw_transaction(&self.rpc_url, raw).map_err(|error| {
            PublicClosePublisherError::Command(format!(
                "publish exact raw close transaction: {error}"
            ))
        })
    }

    fn receipt(&mut self, transaction_hash: &str) -> Result<Option<Value>> {
        let output = Command::new("cast")
            .args([
                "receipt",
                transaction_hash,
                "--json",
                "--async",
                "--rpc-url",
                &self.rpc_url,
            ])
            .output()
            .map_err(|error| {
                PublicClosePublisherError::Command(format!("start receipt query: {error}"))
            })?;
        if !output.status.success() || output.stdout.is_empty() {
            return Ok(None);
        }
        if output.stdout.len() > MAX_RPC_JSON_BYTES {
            return Err(PublicClosePublisherError::Evidence(
                "receipt JSON exceeds size limit".into(),
            ));
        }
        let value: Value = serde_json::from_slice(&output.stdout).map_err(|error| {
            PublicClosePublisherError::Evidence(format!("parse receipt: {error}"))
        })?;
        Ok((!value.is_null()).then_some(value))
    }

    fn event_transaction_hashes(
        &mut self,
        manager: &str,
        topic0: &str,
        indexed_digest: &str,
        from_block: u64,
        through_block: u64,
    ) -> Result<Vec<String>> {
        if from_block > through_block {
            return Err(PublicClosePublisherError::Evidence(
                "event search starts above its durable end block".into(),
            ));
        }
        let filter = canonical_json(&serde_json::json!({
            "address": manager,
            "fromBlock": format!("0x{from_block:x}"),
            "toBlock": format!("0x{through_block:x}"),
            "topics": [topic0, indexed_digest],
        }));
        let output = self.output(
            &["rpc", "eth_getLogs", &filter, "--rpc-url", &self.rpc_url],
            "discover exact close event",
            MAX_RPC_JSON_BYTES,
        )?;
        let logs: Vec<Value> = serde_json::from_str(output.trim()).map_err(|error| {
            PublicClosePublisherError::Evidence(format!("parse exact close event search: {error}"))
        })?;
        let mut hashes = BTreeMap::<String, ()>::new();
        for log in logs {
            if log.get("removed").and_then(Value::as_bool).unwrap_or(false) {
                return Err(PublicClosePublisherError::Evidence(
                    "finalized close event search returned a removed log".into(),
                ));
            }
            let log_address = log.get("address").and_then(Value::as_str).ok_or_else(|| {
                PublicClosePublisherError::Evidence(
                    "close event search returned a log without address".into(),
                )
            })?;
            let topics = log.get("topics").and_then(Value::as_array).ok_or_else(|| {
                PublicClosePublisherError::Evidence(
                    "close event search returned a log without topics".into(),
                )
            })?;
            if !same_hex(log_address, manager)
                || topics.len() < 2
                || !topics[0]
                    .as_str()
                    .is_some_and(|value| same_hex(value, topic0))
                || !topics[1]
                    .as_str()
                    .is_some_and(|value| same_hex(value, indexed_digest))
            {
                return Err(PublicClosePublisherError::Evidence(
                    "close event search returned a log outside its exact filter".into(),
                ));
            }
            let number = log
                .get("blockNumber")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    PublicClosePublisherError::Evidence(
                        "close event search returned a log without blockNumber".into(),
                    )
                })?;
            let number = quantity_u64(number, "event blockNumber")
                .map_err(PublicClosePublisherError::Evidence)?;
            if number < from_block || number > through_block {
                return Err(PublicClosePublisherError::Evidence(
                    "close event search returned an out-of-range block".into(),
                ));
            }
            let hash = log
                .get("transactionHash")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    PublicClosePublisherError::Evidence(
                        "close event search returned a log without transactionHash".into(),
                    )
                })?;
            hashes.insert(
                normalize_hex(hash, 32, "event.transactionHash")
                    .map_err(PublicClosePublisherError::Evidence)?,
                (),
            );
        }
        Ok(hashes.into_keys().collect())
    }
}
