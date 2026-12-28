//! Deploying the settlement contracts and validating what the deployment broadcast.

use super::*;

// ─── Wallet testnet UX: settlement deploy + L1 deposit import + partial withdrawal ────────

/// The ONE chain id that may use the wallet-demo deployment manifest.
///
/// `DeployWalletSettlement.s.sol` now deploys the same real circuit-specific pinned-v2 verifier
/// boundary as production. It remains local-only because the surrounding demo workflow and short
/// challenge window are not a reviewed release manifest, not because proof verification is mocked.
pub(crate) const DEVNET_CHAIN_ID: u64 = 31337;

/// Which forge script `deploy-settlement` will run, chosen from the chain id the RPC reports.
///
/// Keeping the two manifests as typed variants prevents the demo-only script from becoming an
/// accidental real-network default while making the security property explicit: both variants use
/// real pinned-v2 MLE verification; only their operational deployment policy differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettlementDeployPlan {
    /// anvil only — real pinned-v2 circuit adapters, with the wallet-demo challenge policy.
    DevnetV2,
    /// Every other chain — real pinned-v2 MLE/WHIR verifier data for all four
    /// settlement statements, real challenge period, `registerSettlementManager`.
    RealChain,
}

impl SettlementDeployPlan {
    /// The forge script path, relative to the contracts checkout.
    ///
    /// The wallet-demo script remains reachable only through the chain-id-gated devnet variant.
    pub(crate) fn script(self) -> &'static str {
        match self {
            Self::DevnetV2 => "script/DeployWalletSettlement.s.sol",
            Self::RealChain => "script/DeployCloseCli.s.sol",
        }
    }

    /// The `--tc` contract name inside that script.
    pub(crate) fn contract(self) -> &'static str {
        match self {
            Self::DevnetV2 => "DeployWalletSettlement",
            Self::RealChain => "DeployCloseCli",
        }
    }

    /// Human label for the announcement line the drivers and tests read.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::DevnetV2 => "devnet-pinned-v2",
            Self::RealChain => "real-chain-pinned-v2",
        }
    }
}

/// THE selection rule. Total, pure, and tested exhaustively-by-property in `deploy_plan_tests`.
///
/// SECURITY: fail-closed by construction — every chain id that is not exactly `DEVNET_CHAIN_ID`
/// maps to `RealChain`. There is no "unknown chain" arm or permissive default; an id we cannot
/// read never gets here at all (`rpc_chain_id` dies first).
pub(crate) fn settlement_deploy_plan(chain_id: u64) -> SettlementDeployPlan {
    if chain_id == DEVNET_CHAIN_ID {
        SettlementDeployPlan::DevnetV2
    } else {
        SettlementDeployPlan::RealChain
    }
}

/// Read the chain id from the RPC the caller named.
///
/// SECURITY: the target chain is read from THE CHAIN, never from a flag or an env var — a
/// caller-supplied "this is devnet" claim is exactly the input that could route a public RPC to a
/// demo-only deployment policy. Unparseable output is a hard error: guessing (or defaulting to
/// devnet) would reintroduce that routing hole through the error path.
pub(crate) fn rpc_chain_id(rpc: &str) -> u64 {
    let raw = cast(&["chain-id", "--rpc-url", rpc]);
    raw.trim().parse::<u64>().unwrap_or_else(|e| {
        die(format!(
            "cannot read the chain id from {rpc} ({e}; got {:?}) — REFUSING to guess. \
             `deploy-settlement` picks a chain-policy-specific deploy manifest from this value.",
            raw.trim()
        ))
    })
}

/// THE registration record the settlement deploy scripts read (`pw_reg.json`,
/// `cli_reg_record.json`), as a value. ONE producer, so the two commands that stage a record cannot
/// drift.
///
/// SECURITY (Option B — why there are TWO delegate-count fields, and why neither is named
/// `delegate_count`): a registration record feeds two structurally different consumers, and a
/// single field feeding both is precisely the defect this shape exists to prevent.
///
///   * `reg_delegate_count` — the L1 REGISTRATION RECORD's count. ALWAYS 0. L1 registration is
///     cosigners-only: `ChannelRegStepCircuit` CONSTRAINS the `delegate_count` limb to zero
///     (`assert_zero` in `ChannelRegStepTarget::new`), so a registration transaction carrying a
///     nonzero one is UNPROVABLE — the reg-chain step can never fold it and the channel is stuck in
///     the validity chain. Independently, the proving side has always built this preimage
///     cosigner-only (`wallet_core::build_channel_withdrawal`), so a delegate-bearing registration
///     never matched the proof either. `deploy-settlement`'s devnet path used to pass the LIVE
///     snapshot count here (`wallet-live-work/chN/channel_snapshot.json` carries delegates), which
///     is the conflation this function removes.
///   * `active_delegate_count` — the LIVE count frozen by the `ChannelSettlementManager`. Close PI
///     limb 94 must equal this count, and the full participant identity below is committed by one
///     immutable Merkle root. Delegates prove their `(slot, pk_g, recipient)` leaf when requesting
///     a unilateral close; they are intentionally not expanded into deployment-time SSTOREs.
///
/// The four arrays carry the ACTIVE participants, MEMBERS FIRST (`0..member_count`) then delegates
/// (`member_count..member_count + active_delegate_count`). `RegRecordLib.sol` — the single reader
/// on the Solidity side — hands `registerChannel` the leading cosigner slice with a CONSTANT zero
/// delegate count, and hands the manager the whole set with `active_delegate_count`.
/// Whether the participant snapshot registered at settlement deployment is an exact PREFIX of the
/// live participant list (members first, then delegates). Delegates are appended after deployment
/// and never removed; the sig-cluster never changes. So every deployed leaf must still be present,
/// unchanged, in its slot, and the live list may only be longer.
pub(crate) fn deployed_participants_are_prefix(
    deployed_root: Bytes32,
    deployed_count: u32,
    pk_gs: &[String],
    recipients: &[String],
) -> bool {
    let deployed = (deployed_count as usize);
    recipients.len() == pk_gs.len()
        && pk_gs.len() >= deployed
        && settlement_participant_root(&pk_gs[..deployed], &recipients[..deployed]) == deployed_root
}

pub(crate) fn settlement_participant_root(pk_gs: &[String], recipients: &[String]) -> Bytes32 {
    const LEAF_DOMAIN: [u8; 4] = *b"IMPR";
    const NODE_DOMAIN: [u8; 4] = *b"IMPN";
    assert_eq!(pk_gs.len(), recipients.len());
    assert!(pk_gs.len() <= MAX_CHANNEL_MEMBERS);

    // Only the occupied prefix is materialized: an unoccupied leaf is the zero word, so a missing
    // right child at height `k` is the root of an all-zero subtree of height `k` (`zero`). Same
    // root as the full 2^20-leaf tree (pinned by `sparse_participant_root_matches_the_full_tree`).
    let mut nodes = vec![[0u8; 32]; pk_gs.len()];
    for (slot, (pk_g_hex, recipient_hex)) in pk_gs.iter().zip(recipients).enumerate() {
        let pk_g = Bytes32::from_hex(pk_g_hex)
            .unwrap_or_else(|e| die(format!("participant slot {slot} pk_g: {e:?}")));
        let recipient = Address::from_hex(recipient_hex)
            .unwrap_or_else(|e| die(format!("participant slot {slot} recipient: {e:?}")));
        if pk_g == Bytes32::default() || recipient == Address::default() {
            die(format!(
                "participant slot {slot} has a zero pk_g or recipient"
            ));
        }
        let mut preimage = Vec::with_capacity(4 + 4 + 32 + 20);
        preimage.extend_from_slice(&LEAF_DOMAIN);
        preimage.extend_from_slice(&(slot as u32).to_be_bytes());
        preimage.extend_from_slice(&pk_g.to_bytes_be());
        preimage.extend_from_slice(&recipient.to_bytes_be());
        nodes[slot] = keccak_hash::keccak(preimage).0;
    }
    let node = |left: &[u8; 32], right: &[u8; 32]| {
        let mut preimage = Vec::with_capacity(68);
        preimage.extend_from_slice(&NODE_DOMAIN);
        preimage.extend_from_slice(left);
        preimage.extend_from_slice(right);
        keccak_hash::keccak(preimage).0
    };
    // Depth = log2(MAX_CHANNEL_MEMBERS) = `ChannelSettlementManager.PARTICIPANT_TREE_DEPTH`.
    let depth = MAX_CHANNEL_MEMBERS.trailing_zeros();
    let mut zero = [0u8; 32];
    for _ in 0..depth {
        nodes = nodes
            .chunks(2)
            .map(|pair| node(&pair[0], pair.get(1).unwrap_or(&zero)))
            .collect();
        zero = node(&zero, &zero);
    }
    Bytes32::from_bytes_be(nodes.first().unwrap_or(&zero)).expect("32-byte participant root")
}

pub(crate) fn settlement_reg_json(
    channel_id: u32,
    member_count: usize,
    active_delegate_count: usize,
    pk_gs: &[String],
    pk_bs: &[String],
    regev_pk_digests: &[String],
    recipients: &[String],
) -> serde_json::Value {
    let active = member_count + active_delegate_count;
    assert!(
        pk_gs.len() == active
            && pk_bs.len() == active
            && regev_pk_digests.len() == active
            && recipients.len() == active,
        "settlement_reg_json: the arrays must hold member_count + active_delegate_count = {active} \
         entries (members first), got {}/{}/{}/{}",
        pk_gs.len(),
        pk_bs.len(),
        regev_pk_digests.len(),
        recipients.len()
    );
    assert!(
        active <= MAX_CHANNEL_MEMBERS,
        "active participants exceed 1024"
    );
    let participant_root = settlement_participant_root(pk_gs, recipients);
    serde_json::json!({
        "channel_id": channel_id,
        "bp_member_slot": BP_SLOT,
        "member_count": member_count,
        // SECURITY: a LITERAL zero, never a variable. See the doc comment above.
        "reg_delegate_count": 0,
        "active_delegate_count": active_delegate_count,
        "participant_root": participant_root.to_hex(),
        "member_pk_gs": pk_gs,
        "member_pk_bs": pk_bs,
        "regev_pk_digests": regev_pk_digests,
        "recipients": recipients,
    })
}

pub(crate) fn staged_settlement_identity(reg: &serde_json::Value) -> (Bytes32, u32) {
    let root = reg["participant_root"]
        .as_str()
        .and_then(|s| Bytes32::from_hex(s).ok())
        .unwrap_or_else(|| die("staged settlement record has no valid participant_root"));
    let count = reg["member_count"]
        .as_u64()
        .and_then(|m| reg["active_delegate_count"].as_u64().map(|d| m + d))
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or_else(|| die("staged settlement record has an invalid participant count"));
    (root, count)
}

/// Phase 1: persist the PREPARED deployment identity BEFORE any deployment broadcast.  While it is
/// PREPARED, delegate joins pause (the deployment registers exactly this participant snapshot); a
/// failed or interrupted deployment keeps them paused until it is resumed and ACTIVE.  A retry may
/// resume only this exact snapshot/root/count/rollup identity; it can never deploy a newer join
/// set. After ACTIVE, delegates join again (the deployed set stays a prefix); the cosigner set does
/// not.
pub(crate) fn prepare_settlement_binding(
    state: &mut CliState,
    reg: &serde_json::Value,
    rollup: &str,
) {
    let (participant_root, participant_count) = staged_settlement_identity(reg);
    let expected_digest = state.snapshot.state.digest;
    if let Some(existing) = &state.settlement_binding {
        let same = existing.channel_id == channel_id_env()
            && existing.snapshot_state_digest == expected_digest
            && existing.participant_root == participant_root
            && existing.participant_count == participant_count
            && strip0x(&existing.rollup).eq_ignore_ascii_case(&strip0x(rollup));
        if !same {
            die(format!(
                "settlement PREPARED identity mismatch: cli_state freezes root {} / state {} / \
                 count {} / rollup {}, while this run proposes root {} / state {} / count {} / \
                 rollup {}. Refusing a different participant set after the crash boundary.",
                existing.participant_root,
                existing.snapshot_state_digest,
                existing.participant_count,
                existing.rollup,
                participant_root,
                expected_digest,
                participant_count,
                rollup,
            ));
        }
        if existing.status == SettlementBindingStatus::Active {
            die("settlement binding is already ACTIVE in cli_state.json");
        }
        eprintln!(
            "[deploy-settlement] resuming the identical fsynced PREPARED participant identity"
        );
        return;
    }
    state.settlement_binding = Some(SettlementBinding {
        status: SettlementBindingStatus::Prepared,
        channel_id: channel_id_env(),
        snapshot_state_digest: expected_digest,
        participant_root,
        participant_count,
        rollup: rollup.to_string(),
        verifier: None,
        manager: None,
        materializer: None,
        deployment: None,
        activation_checkpoint: None,
        runtime_code_hashes: None,
    });
    save_state(state);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RealSettlementDeployMode {
    Fresh,
    Resume,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SettlementBroadcastAddresses {
    /// The CloseAssetBacking `MleVerifierV2` core / `PinnedMleVerifierV2` adapter the
    /// materializer's constructor pinned (deployed from the staged bundle config).
    pub(crate) backing_mle_core: String,
    pub(crate) backing_mle_adapter: String,
    pub(crate) verifier: String,
    pub(crate) manager: String,
    pub(crate) materializer: String,
    pub(crate) mle_v2_cores: [String; 4],
    pub(crate) mle_v2_adapters: [String; 4],
    /// `None` while Foundry has not sent the final registration yet (its artifact entry carries
    /// `"hash": null`): a run whose estimate failed mid-sequence must still be resumable.
    pub(crate) registration_tx_hash: Option<Bytes32>,
    pub(crate) registration_calldata_hash: Bytes32,
    pub(crate) registration_nonce: u64,
}

pub(crate) const SETTLEMENT_BROADCAST_ARTIFACT_MAX_BYTES: u64 = 8 * 1024 * 1024;
pub(crate) const PUBLIC_CLOSE_MANIFEST_MAX_BYTES: u64 = 256 * 1024;
pub(crate) const CLOSE_BACKING_MLE_MAX_BYTES: u64 = 32 * 1024 * 1024;
pub(crate) const CLOSE_BACKING_MLE_CONFIG_MAX_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const CLOSE_BACKING_PUBLIC_INPUTS_MAX_BYTES: u64 = 64 * 1024;
pub(crate) const CLOSE_BACKING_PUBLIC_INPUTS: usize = intmax3_zkp::circuits::channel::close_asset_backing_circuit::CLOSE_ASSET_BACKING_PUBLIC_INPUTS_LEN;
/// Must equal `public_close_prover::PUBLIC_CLOSE_BUNDLE_SCHEMA_VERSION` (schema 3: wire-v3
/// compact artifacts plus the backing deployment config).
pub(crate) const CLOSE_BACKING_BUNDLE_SCHEMA_VERSION: u64 =
    intmax3_zkp::public_close_prover::PUBLIC_CLOSE_BUNDLE_SCHEMA_VERSION as u64;
pub(crate) const CLOSE_BACKING_STAGED_FILES: [&str; 4] = [
    STAGED_CLOSE_BACKING_MANIFEST,
    STAGED_CLOSE_BACKING_MLE,
    STAGED_CLOSE_BACKING_MLE_CONFIG,
    STAGED_CLOSE_BACKING_PUBLIC_INPUTS,
];
/// V3: pinned-v2 adapters for the four settlement statements (V2) AND the constructor-pinned
/// CloseAssetBacking adapter staged from the public-close bundle.
pub(crate) const SETTLEMENT_PLAN_DOMAIN: &[u8] = b"INTMAX_SETTLEMENT_DEPLOY_PLAN_V3";

#[derive(Debug)]
pub(crate) struct ValidatedCloseBackingBundle {
    pub(crate) manifest: Vec<u8>,
    pub(crate) mle: Vec<u8>,
    pub(crate) mle_config: Vec<u8>,
    pub(crate) public_inputs: Vec<u8>,
}

pub(crate) fn read_bounded_regular_file(
    path: &Path,
    maximum: u64,
    what: &str,
) -> Result<Vec<u8>, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("stat {what} {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "{what} {} is not a regular non-symlink file",
            path.display()
        ));
    }
    if metadata.len() > maximum {
        return Err(format!(
            "{what} {} is {} bytes, above the {maximum}-byte limit",
            path.display(),
            metadata.len()
        ));
    }
    let bytes =
        fs::read(path).map_err(|error| format!("read {what} {}: {error}", path.display()))?;
    if bytes.len() as u64 > maximum {
        return Err(format!(
            "{what} {} changed while reading and now exceeds the {maximum}-byte limit",
            path.display()
        ));
    }
    Ok(bytes)
}

pub(crate) fn json_required_u64(value: &serde_json::Value, field: &str) -> Result<u64, String> {
    value
        .get(field)
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("JSON field `{field}` is missing or not a canonical u64"))
}

pub(crate) fn json_required_string<'a>(
    value: &'a serde_json::Value,
    field: &str,
) -> Result<&'a str, String> {
    value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("public-close manifest `{field}` is missing or not a string"))
}

pub(crate) fn canonical_hex(value: &str, bytes: usize, what: &str) -> Result<String, String> {
    let body = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if body.len() != bytes * 2 || !body.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("{what} must be exactly {bytes} bytes of hex"));
    }
    Ok(format!("0x{}", body.to_ascii_lowercase()))
}

pub(crate) fn close_backing_sha256(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(Sha256::digest(bytes)))
}

pub(crate) fn close_backing_public_input(
    value: &serde_json::Value,
    index: usize,
) -> Result<u64, String> {
    match value {
        serde_json::Value::String(value) => value.parse::<u64>().map_err(|_| {
            format!("CloseAssetBacking public input {index} is not a canonical decimal u64")
        }),
        serde_json::Value::Number(value) => value.as_u64().ok_or_else(|| {
            format!("CloseAssetBacking public input {index} is not a canonical u64")
        }),
        _ => Err(format!(
            "CloseAssetBacking public input {index} is neither a decimal string nor an integer"
        )),
    }
}

pub(crate) fn parse_close_backing_public_inputs(
    value: &serde_json::Value,
    what: &str,
) -> Result<Vec<u64>, String> {
    let values = value
        .as_array()
        .ok_or_else(|| format!("{what} must be a JSON array"))?;
    if values.len() != CLOSE_BACKING_PUBLIC_INPUTS {
        return Err(format!(
            "{what} has {} limbs; the CloseAssetBacking circuit requires exactly {CLOSE_BACKING_PUBLIC_INPUTS}",
            values.len()
        ));
    }
    let parsed = values
        .iter()
        .enumerate()
        .map(|(index, value)| close_backing_public_input(value, index))
        .collect::<Result<Vec<_>, _>>()?;
    if parsed
        .iter()
        .enumerate()
        .any(|(i, value)| i != 25 && i != 26 && *value > u32::MAX as u64)
    {
        return Err(format!("{what} contains a non-canonical u32 limb"));
    }
    if parsed[25] >= (1u64 << 63) {
        return Err(format!("{what} anchor block is not a canonical u63"));
    }
    if parsed[26] > parsed[25] {
        return Err(format!(
            "{what} processed-send block is not a canonical u63 at or below its anchor"
        ));
    }
    Ok(parsed)
}

pub(crate) fn close_backing_limb_bytes32(inputs: &[u64], offset: usize) -> String {
    let mut bytes = [0u8; 32];
    for index in 0..8 {
        bytes[index * 4..index * 4 + 4]
            .copy_from_slice(&(inputs[offset + index] as u32).to_be_bytes());
    }
    format!("0x{}", hex::encode(bytes))
}

/// Decode one wire-v3 `proof.publicInputs` limb (`0x` + 16 lowercase hex digits).
pub(crate) fn close_backing_v2_public_input(value: &str, index: usize) -> Result<u64, String> {
    let digits = value.strip_prefix("0x").ok_or_else(|| {
        format!("backing MLE proof.publicInputs[{index}] must have a lowercase 0x prefix")
    })?;
    if digits.len() != 16
        || !digits
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(format!(
            "backing MLE proof.publicInputs[{index}] is not a canonical 64-bit Goldilocks limb"
        ));
    }
    u64::from_str_radix(digits, 16)
        .map_err(|error| format!("decode backing MLE proof.publicInputs[{index}]: {error}"))
}

/// Authenticate the CloseAssetBacking wire-v3 artifact pair exactly as the publisher and the
/// materializer will: strict canonical full fixture, proof-free config it must match, and one
/// canonical `.compactProof.bytes`. Returns the 34 raw public-input limbs the proof carries.
pub(crate) fn validate_close_backing_mle_v2(
    mle_bytes: &[u8],
    config_bytes: &[u8],
) -> Result<Vec<u64>, String> {
    let mle_json = std::str::from_utf8(mle_bytes)
        .map_err(|error| format!("backing_mle.json is not UTF-8: {error}"))?;
    let config_json = std::str::from_utf8(config_bytes)
        .map_err(|error| format!("backing_mle_config.json is not UTF-8: {error}"))?;
    let fixture = plonky2_mle::fixture_v2::MleVerifierV2Fixture::from_canonical_json(mle_json)
        .map_err(|error| {
            format!("backing_mle.json is not a strict canonical wire-v3 fixture: {error}")
        })?;
    MleVerifierV2ConfigFixture::from_canonical_json(config_json).map_err(|error| {
        format!("backing_mle_config.json is not a strict canonical wire-v3 config: {error}")
    })?;
    let compact = intmax3_zkp::utils::mle_prover::validate_mle_v2_full_against_config_json(
        mle_json,
        config_json,
    )
    .map_err(|error| format!("backing_mle.json does not match backing_mle_config.json: {error}"))?;
    if compact.is_empty() {
        return Err("backing MLE compact proof is empty".to_string());
    }
    fixture
        .proof
        .public_inputs
        .iter()
        .enumerate()
        .map(|(index, value)| close_backing_v2_public_input(value, index))
        .collect()
}

pub(crate) fn validate_close_backing_bundle_bytes(
    manifest_bytes: &[u8],
    mle_bytes: &[u8],
    mle_config_bytes: &[u8],
    public_input_bytes: &[u8],
    chain_id: u64,
    rollup: &str,
    channel_id: u32,
    balance_vd_sha256: &str,
) -> Result<(), String> {
    let manifest: serde_json::Value = serde_json::from_slice(manifest_bytes)
        .map_err(|error| format!("parse public-close manifest: {error}"))?;
    if !manifest.is_object() {
        return Err("public-close manifest must be a JSON object".to_string());
    }
    if json_required_u64(&manifest, "schemaVersion")? != CLOSE_BACKING_BUNDLE_SCHEMA_VERSION {
        return Err(format!(
            "public-close manifest schemaVersion must be {CLOSE_BACKING_BUNDLE_SCHEMA_VERSION}"
        ));
    }
    if json_required_u64(&manifest, "chainId")? != chain_id {
        return Err("public-close manifest belongs to a different chain".to_string());
    }
    if canonical_hex(
        json_required_string(&manifest, "rollup")?,
        20,
        "manifest rollup",
    )? != canonical_hex(rollup, 20, "backing rollup")?
    {
        return Err("public-close manifest belongs to a different rollup".to_string());
    }
    if json_required_u64(&manifest, "channelId")? != u64::from(channel_id) {
        return Err("public-close manifest belongs to a different channel".to_string());
    }
    if manifest
        .get("selfVerified")
        .and_then(serde_json::Value::as_bool)
        != Some(true)
        || manifest
            .get("keyMaterialConsumed")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
    {
        return Err(
            "public-close manifest must be self-verified and key-material independent".to_string(),
        );
    }
    if canonical_hex(
        json_required_string(&manifest, "balanceVerifierDataSha256")?,
        32,
        "manifest balance verifier-data SHA-256",
    )? != canonical_hex(balance_vd_sha256, 32, "local balance verifier-data SHA-256")?
    {
        return Err(
            "public-close bundle was built against different Balance verifier data".to_string(),
        );
    }
    if json_required_string(&manifest, "backingMleFile")? != "backing_mle.json"
        || json_required_string(&manifest, "backingMleConfigFile")? != "backing_mle_config.json"
        || json_required_string(&manifest, "backingPublicInputsFile")?
            != "backing_public_inputs.json"
    {
        return Err("public-close manifest names unexpected backing files".to_string());
    }
    if json_required_u64(&manifest, "backingMleBytes")? != mle_bytes.len() as u64
        || canonical_hex(
            json_required_string(&manifest, "backingMleSha256")?,
            32,
            "manifest backing MLE SHA-256",
        )? != close_backing_sha256(mle_bytes)
    {
        return Err("backing_mle.json does not match its manifest length/SHA-256".to_string());
    }
    if json_required_u64(&manifest, "backingMleConfigBytes")? != mle_config_bytes.len() as u64
        || canonical_hex(
            json_required_string(&manifest, "backingMleConfigSha256")?,
            32,
            "manifest backing MLE config SHA-256",
        )? != close_backing_sha256(mle_config_bytes)
    {
        return Err(
            "backing_mle_config.json does not match its manifest length/SHA-256".to_string(),
        );
    }
    if canonical_hex(
        json_required_string(&manifest, "backingPublicInputsSha256")?,
        32,
        "manifest backing public-input SHA-256",
    )? != close_backing_sha256(public_input_bytes)
    {
        return Err("backing_public_inputs.json does not match its manifest SHA-256".to_string());
    }
    if json_required_u64(&manifest, "backingPublicInputCount")?
        != CLOSE_BACKING_PUBLIC_INPUTS as u64
    {
        return Err("manifest does not declare the exact 35-limb backing statement".to_string());
    }

    let mle_inputs = validate_close_backing_mle_v2(mle_bytes, mle_config_bytes)?;
    let mle_inputs = parse_close_backing_public_inputs(
        &serde_json::Value::Array(
            mle_inputs
                .into_iter()
                .map(|value| serde_json::Value::String(value.to_string()))
                .collect(),
        ),
        "backing MLE publicInputs",
    )?;
    let public_input_json: serde_json::Value = serde_json::from_slice(public_input_bytes)
        .map_err(|error| format!("parse backing_public_inputs.json: {error}"))?;
    let separate_inputs =
        parse_close_backing_public_inputs(&public_input_json, "backing_public_inputs.json")?;
    if mle_inputs != separate_inputs {
        return Err(
            "backing MLE and separate public-input file describe different statements".to_string(),
        );
    }
    if mle_inputs[0] != u64::from(channel_id) {
        return Err("backing MLE public inputs belong to a different channel".to_string());
    }
    let declared_root = canonical_hex(
        json_required_string(&manifest, "backingFinalizedExtendedStateCommitment")?,
        32,
        "manifest backing finalized root",
    )?;
    if close_backing_limb_bytes32(&mle_inputs, 17) != declared_root {
        return Err("backing MLE finalized root differs from its manifest".to_string());
    }
    if json_required_u64(&manifest, "backingAnchorBlockNumber")? != mle_inputs[25] {
        return Err("backing MLE anchor block differs from its manifest".to_string());
    }
    Ok(())
}

pub(crate) fn load_close_backing_bundle(
    bundle_dir: &Path,
    chain_id: u64,
    rollup: &str,
    channel_id: u32,
    balance_vd_sha256: &str,
) -> Result<ValidatedCloseBackingBundle, String> {
    let metadata = fs::symlink_metadata(bundle_dir)
        .map_err(|error| format!("stat public-close bundle {}: {error}", bundle_dir.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!(
            "public-close bundle {} is not a real non-symlink directory",
            bundle_dir.display()
        ));
    }
    let manifest = read_bounded_regular_file(
        &bundle_dir.join("public_close_manifest.json"),
        PUBLIC_CLOSE_MANIFEST_MAX_BYTES,
        "public-close manifest",
    )?;
    let mle = read_bounded_regular_file(
        &bundle_dir.join("backing_mle.json"),
        CLOSE_BACKING_MLE_MAX_BYTES,
        "CloseAssetBacking MLE artifact",
    )?;
    let mle_config = read_bounded_regular_file(
        &bundle_dir.join("backing_mle_config.json"),
        CLOSE_BACKING_MLE_CONFIG_MAX_BYTES,
        "CloseAssetBacking MLE deployment config",
    )?;
    let public_inputs = read_bounded_regular_file(
        &bundle_dir.join("backing_public_inputs.json"),
        CLOSE_BACKING_PUBLIC_INPUTS_MAX_BYTES,
        "CloseAssetBacking public inputs",
    )?;
    validate_close_backing_bundle_bytes(
        &manifest,
        &mle,
        &mle_config,
        &public_inputs,
        chain_id,
        rollup,
        channel_id,
        balance_vd_sha256,
    )?;
    Ok(ValidatedCloseBackingBundle {
        manifest,
        mle,
        mle_config,
        public_inputs,
    })
}

/// Stage one exact, self-verified CloseAssetBacking artifact before the PREPARED deployment
/// boundary. A retry never imports a new bundle: it revalidates the already plan-digested files.
pub(crate) fn stage_close_backing_bundle(
    contracts_dir: &Path,
    resume_prepared: bool,
    chain_id: u64,
    rollup: &str,
    channel_id: u32,
) {
    secure_private_path(Path::new(BALANCE_VD_FILE));
    let balance_vd = fs::read(BALANCE_VD_FILE)
        .unwrap_or_else(|error| die(format!("read {BALANCE_VD_FILE}: {error}")));
    let balance_vd_sha256 = close_backing_sha256(&balance_vd);
    let data_dir = contracts_dir.join("test/data");
    let staged_manifest = data_dir.join(STAGED_CLOSE_BACKING_MANIFEST);
    let staged_mle = data_dir.join(STAGED_CLOSE_BACKING_MLE);
    let staged_mle_config = data_dir.join(STAGED_CLOSE_BACKING_MLE_CONFIG);
    let staged_public_inputs = data_dir.join(STAGED_CLOSE_BACKING_PUBLIC_INPUTS);

    if !resume_prepared {
        let bundle = std::env::var(PUBLIC_CLOSE_BUNDLE_ENV).unwrap_or_else(|_| {
            die(format!(
                "production deploy-settlement requires {PUBLIC_CLOSE_BUNDLE_ENV}=<directory> \
                 naming a self-verified `public_close_prover --output-dir` bundle. The backing \
                 adapter config cannot be inferred from or replaced by close_intent_mle*.json."
            ))
        });
        let bundle = load_close_backing_bundle(
            Path::new(&bundle),
            chain_id,
            rollup,
            channel_id,
            &balance_vd_sha256,
        )
        .unwrap_or_else(|error| die(format!("invalid {PUBLIC_CLOSE_BUNDLE_ENV}: {error}")));
        // Manifest is the commit marker: a crash before it lands leaves no apparently complete
        // staged set, and no PREPARED state has been written yet.
        write_private_bytes_at(&staged_mle, &bundle.mle);
        write_private_bytes_at(&staged_mle_config, &bundle.mle_config);
        write_private_bytes_at(&staged_public_inputs, &bundle.public_inputs);
        write_private_bytes_at(&staged_manifest, &bundle.manifest);
    }

    let staged = ValidatedCloseBackingBundle {
        manifest: read_bounded_regular_file(
            &staged_manifest,
            PUBLIC_CLOSE_MANIFEST_MAX_BYTES,
            "staged public-close manifest",
        )
        .unwrap_or_else(|error| die(error)),
        mle: read_bounded_regular_file(
            &staged_mle,
            CLOSE_BACKING_MLE_MAX_BYTES,
            "staged CloseAssetBacking MLE artifact",
        )
        .unwrap_or_else(|error| die(error)),
        mle_config: read_bounded_regular_file(
            &staged_mle_config,
            CLOSE_BACKING_MLE_CONFIG_MAX_BYTES,
            "staged CloseAssetBacking MLE deployment config",
        )
        .unwrap_or_else(|error| die(error)),
        public_inputs: read_bounded_regular_file(
            &staged_public_inputs,
            CLOSE_BACKING_PUBLIC_INPUTS_MAX_BYTES,
            "staged CloseAssetBacking public inputs",
        )
        .unwrap_or_else(|error| die(error)),
    };
    validate_close_backing_bundle_bytes(
        &staged.manifest,
        &staged.mle,
        &staged.mle_config,
        &staged.public_inputs,
        chain_id,
        rollup,
        channel_id,
        &balance_vd_sha256,
    )
    .unwrap_or_else(|error| {
        die(format!(
            "staged CloseAssetBacking deployment input is invalid: {error}; refusing to deploy or resume"
        ))
    });
}

pub(crate) fn append_deployment_digest_field(preimage: &mut Vec<u8>, field: &[u8]) {
    preimage.extend_from_slice(&(field.len() as u64).to_be_bytes());
    preimage.extend_from_slice(field);
}

/// Commit the PREPARED record to every local input which determines the broadcast.  This is not a
/// substitute for inspecting `run-latest.json` (done separately); it prevents a retry after an
/// upgrade or fixture replacement from silently treating a different build as the same attempt.
pub(crate) fn settlement_deployment_plan_digest(
    contracts_dir: &Path,
    chain_id: u64,
    broadcaster: &str,
    start_nonce: u64,
    rollup: &str,
    state_digest: Bytes32,
    reg: &serde_json::Value,
    existing_settlement_manager: &str,
) -> Result<Bytes32, String> {
    // Security-critical repo-owned sources for the existing-rollup attach and its linked v2
    // verifier libraries. Keeping this explicit makes relevant source changes invalidate --resume;
    // in particular, no retired v1 verifier source is treated as the production deployment plan.
    const PLAN_FILES: &[&str] = &[
        "foundry.toml",
        "script/DeployCloseCli.s.sol",
        "script/DeployConfig.sol",
        "script/FixtureLib.sol",
        "script/RegRecordLib.sol",
        "src/BlobKZGVerifier.sol",
        "src/ChannelSettlementManager.sol",
        "src/ChannelSettlementVerifier.sol",
        "src/CloseFundingMaterializer.sol",
        "src/IPinnedMleVerifierV2.sol",
        "src/IntmaxRollup.sol",
        "src/SafeERC20.sol",
        "lib/polygon-plonky2/mle/contracts/src/CanonicalWhirProfileV2.sol",
        "lib/polygon-plonky2/mle/contracts/src/CircuitConfigV2.sol",
        "lib/polygon-plonky2/mle/contracts/src/CompactMleProofV2.sol",
        "lib/polygon-plonky2/mle/contracts/src/CosetInterpolationConstants.sol",
        "lib/polygon-plonky2/mle/contracts/src/CosetInterpolationGateExt3.sol",
        "lib/polygon-plonky2/mle/contracts/src/MleProofErrors.sol",
        "lib/polygon-plonky2/mle/contracts/src/MleVerifierV2.sol",
        "lib/polygon-plonky2/mle/contracts/src/OuterLogupExt3Verifier.sol",
        "lib/polygon-plonky2/mle/contracts/src/PackedClaimExt3.sol",
        "lib/polygon-plonky2/mle/contracts/src/PinnedMleVerifierV2.sol",
        "lib/polygon-plonky2/mle/contracts/src/Plonky2GateEvaluatorExt3.sol",
        "lib/polygon-plonky2/mle/contracts/src/PoseidonConstants.sol",
        "lib/polygon-plonky2/mle/contracts/src/PoseidonGate.sol",
        "lib/polygon-plonky2/mle/contracts/src/PoseidonGateExt3.sol",
        "lib/polygon-plonky2/mle/contracts/src/PoseidonPublicInputsHash.sol",
        "lib/polygon-plonky2/mle/contracts/src/TranscriptV2.sol",
        "lib/polygon-plonky2/mle/contracts/src/generated/MleWhirV2.sol",
        "lib/polygon-plonky2/mle/contracts/src/generated/WhirProfilesV2.sol",
        "lib/polygon-plonky2/mle/contracts/src/spongefish/GoldilocksExt3.sol",
        "lib/polygon-plonky2/mle/contracts/src/spongefish/Keccak256Chain.sol",
        "lib/polygon-plonky2/mle/contracts/src/spongefish/SpongefishMerkle.sol",
        "lib/polygon-plonky2/mle/contracts/src/spongefish/SpongefishWhir.sol",
        "lib/polygon-plonky2/mle/contracts/src/spongefish/SpongefishWhirVerify.sol",
        "lib/polygon-plonky2/mle/contracts/src/spongefish/WhirLinearAlgebra.sol",
    ];

    let mut preimage = Vec::new();
    preimage.extend_from_slice(SETTLEMENT_PLAN_DOMAIN);
    let late_config_path = std::env::var("LATE_MLE_CONFIG_PATH")
        .map_err(|_| "LATE_MLE_CONFIG_PATH is required".to_string())?;
    let late_config = fs::read(contracts_dir.join(late_config_path))
        .map_err(|e| format!("late verifier config: {e}"))?;
    append_deployment_digest_field(&mut preimage, &late_config);
    let late_deposit_config_path = std::env::var("LATE_DEPOSIT_MLE_CONFIG_PATH")
        .map_err(|_| "LATE_DEPOSIT_MLE_CONFIG_PATH is required".to_string())?;
    let late_deposit_config = fs::read(contracts_dir.join(late_deposit_config_path))
        .map_err(|e| format!("late deposit verifier config: {e}"))?;
    append_deployment_digest_field(&mut preimage, b"late_deposit_config");
    append_deployment_digest_field(&mut preimage, &late_deposit_config);
    append_deployment_digest_field(&mut preimage, &chain_id.to_be_bytes());
    append_deployment_digest_field(&mut preimage, strip0x(broadcaster).as_bytes());
    append_deployment_digest_field(&mut preimage, &start_nonce.to_be_bytes());
    append_deployment_digest_field(&mut preimage, strip0x(rollup).as_bytes());
    append_deployment_digest_field(&mut preimage, &state_digest.to_bytes_be());
    let reg_bytes =
        serde_json::to_vec(reg).map_err(|e| format!("serialize settlement record: {e}"))?;
    append_deployment_digest_field(&mut preimage, &reg_bytes);
    // Appended only when set, so a first-stack plan keeps its historical digest.
    if !existing_settlement_manager.is_empty() {
        append_deployment_digest_field(&mut preimage, b"existing_settlement_manager");
        append_deployment_digest_field(
            &mut preimage,
            strip0x(existing_settlement_manager).as_bytes(),
        );
    }
    // The validity configuration the attached rollup is checked against, when it is the producer's
    // export rather than the fixture below (likewise appended only when set).
    if let Some(path) = rollup_validity_config_path(chain_id)? {
        let bytes = fs::read(&path)
            .map_err(|e| format!("read {ROLLUP_VALIDITY_CONFIG_ENV} {}: {e}", path.display()))?;
        append_deployment_digest_field(&mut preimage, b"rollup_validity_config");
        append_deployment_digest_field(&mut preimage, &bytes);
    }

    for relative in PLAN_FILES {
        let bytes = fs::read(contracts_dir.join(relative))
            .map_err(|e| format!("read settlement plan input {relative}: {e}"))?;
        append_deployment_digest_field(&mut preimage, relative.as_bytes());
        append_deployment_digest_field(&mut preimage, &bytes);
    }
    for relative in CLOSE_CLI_FIXTURES {
        let relative = format!("test/data/{relative}");
        let bytes = fs::read(contracts_dir.join(&relative))
            .map_err(|e| format!("read settlement fixture {relative}: {e}"))?;
        append_deployment_digest_field(&mut preimage, relative.as_bytes());
        append_deployment_digest_field(&mut preimage, &bytes);
    }
    for relative in CLOSE_BACKING_STAGED_FILES {
        let relative = format!("test/data/{relative}");
        let bytes = fs::read(contracts_dir.join(&relative))
            .map_err(|e| format!("read staged CloseAssetBacking input {relative}: {e}"))?;
        append_deployment_digest_field(&mut preimage, relative.as_bytes());
        append_deployment_digest_field(&mut preimage, &bytes);
    }

    Bytes32::from_bytes_be(&keccak_hash::keccak(preimage).0)
        .map_err(|e| format!("construct settlement plan digest: {e:?}"))
}

pub(crate) fn settlement_broadcast_artifact_relative_path(chain_id: u64) -> String {
    format!("broadcast/DeployCloseCli.s.sol/{chain_id}/run-latest.json")
}

pub(crate) fn expected_settlement_deployment_intent(
    contracts_dir: &Path,
    chain_id: u64,
    broadcaster: &str,
    start_nonce: u64,
    start_block: u64,
    rollup: &str,
    state_digest: Bytes32,
    reg: &serde_json::Value,
) -> Result<SettlementDeploymentIntent, String> {
    let late_incoming_verifier = canonical_hex(
        &std::env::var("LATE_INCOMING_VERIFIER")
            .map_err(|_| "LATE_INCOMING_VERIFIER is required".to_string())?,
        20,
        "late incoming verifier",
    )?;
    let late_deposit_verifier = canonical_hex(
        &std::env::var("LATE_DEPOSIT_VERIFIER")
            .map_err(|_| "LATE_DEPOSIT_VERIFIER is required".to_string())?,
        20,
        "late deposit verifier",
    )?;
    let existing_settlement_manager = existing_settlement_manager_env()?;
    Ok(SettlementDeploymentIntent {
        late_incoming_verifier,
        late_deposit_verifier,
        existing_settlement_manager: existing_settlement_manager.clone(),
        chain_id,
        broadcaster: broadcaster.to_string(),
        start_nonce,
        start_block,
        broadcast_artifact_path: settlement_broadcast_artifact_relative_path(chain_id),
        plan_digest: settlement_deployment_plan_digest(
            contracts_dir,
            chain_id,
            broadcaster,
            start_nonce,
            rollup,
            state_digest,
            reg,
            &existing_settlement_manager,
        )?,
    })
}

pub(crate) const EXISTING_SETTLEMENT_MANAGER_ENV: &str = "EXISTING_SETTLEMENT_MANAGER";

/// The sibling manager named by `EXISTING_SETTLEMENT_MANAGER`, canonical lowercase hex, or empty.
pub(crate) fn existing_settlement_manager_env() -> Result<String, String> {
    match std::env::var(EXISTING_SETTLEMENT_MANAGER_ENV) {
        Ok(value) if !value.trim().is_empty() => {
            canonical_hex(value.trim(), 20, "existing settlement manager")
        }
        _ => Ok(String::new()),
    }
}

/// The close-funding materializer (and its CloseAssetBacking adapter/core) a deployment reuses
/// from a sibling channel's registered manager instead of creating.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReusedCloseFunding {
    pub(crate) materializer: String,
    pub(crate) backing_mle_core: String,
    pub(crate) backing_mle_adapter: String,
}

/// Resolve and check the reused materializer before anything is staged or sent: the manager must
/// be registered on THIS rollup, and its materializer bound to this rollup, the pinned
/// late-incoming adapter and a CloseAssetBacking adapter carrying the staged configuration. The
/// activation readback re-checks all of it at the finalized checkpoint.
pub(crate) fn reused_close_funding(
    rpc: &str,
    chain_id: u64,
    rollup: &str,
    existing_manager: &str,
    late_adapter: &str,
    late_deposit_adapter: &str,
    backing_pin: &SettlementMleV2ConfigPin,
) -> Option<ReusedCloseFunding> {
    if existing_manager.is_empty() {
        return None;
    }
    let registered = cast_call(
        rpc,
        rollup,
        "isRegisteredSettlementManager(address)(bool)",
        &[existing_manager],
    );
    let registry = cast_call(rpc, existing_manager, "registry()(address)", &[]);
    if registered != "true" || !strip0x(&registry).eq_ignore_ascii_case(&strip0x(rollup)) {
        die(format!(
            "{EXISTING_SETTLEMENT_MANAGER_ENV} {existing_manager} is not a settlement manager \
             registered on rollup {rollup} (registered={registered}, registry={registry})"
        ));
    }
    let materializer = cast_call(
        rpc,
        existing_manager,
        "closeFundingMaterializer()(address)",
        &[],
    );
    let materializer_rollup = cast_call(rpc, &materializer, "rollup()(address)", &[]);
    let materializer_late = cast_call(
        rpc,
        &materializer,
        "lateIncomingMleVerifier()(address)",
        &[],
    );
    let materializer_late_deposit =
        cast_call(rpc, &materializer, "lateDepositMleVerifier()(address)", &[]);
    if !strip0x(&materializer_rollup).eq_ignore_ascii_case(&strip0x(rollup))
        || !strip0x(&materializer_late).eq_ignore_ascii_case(&strip0x(late_adapter))
        || !strip0x(&materializer_late_deposit).eq_ignore_ascii_case(&strip0x(late_deposit_adapter))
    {
        die(format!(
            "materializer {materializer} of {existing_manager} is bound to rollup \
             {materializer_rollup}, late-incoming adapter {materializer_late} and late-deposit \
             adapter {materializer_late_deposit}, not {rollup} / {late_adapter} / {late_deposit_adapter}"
        ));
    }
    let backing_mle_adapter = cast_call(rpc, &materializer, "backingMleVerifier()(address)", &[]);
    let backing_mle_core =
        require_mle_v2_pair_pin(rpc, chain_id, &backing_mle_adapter, None, backing_pin, None);
    Some(ReusedCloseFunding {
        materializer,
        backing_mle_core,
        backing_mle_adapter,
    })
}

pub(crate) fn settlement_deploy_mode_for_intent(
    prepared_binding_exists: bool,
    existing: Option<&SettlementDeploymentIntent>,
    expected: &SettlementDeploymentIntent,
) -> Result<RealSettlementDeployMode, String> {
    match (prepared_binding_exists, existing) {
        (false, None) => Ok(RealSettlementDeployMode::Fresh),
        (true, None) => Err(
            "PREPARED settlement has no broadcast recovery identity; fresh rerun forbidden"
                .to_string(),
        ),
        (false, Some(_)) => {
            Err("deployment intent exists without a PREPARED settlement binding".to_string())
        }
        (true, Some(existing)) if existing == expected => Ok(RealSettlementDeployMode::Resume),
        (true, Some(existing)) => Err(format!(
            "persisted settlement broadcast identity {:?} does not match this run {:?}",
            existing, expected
        )),
    }
}

/// How a retry of a PREPARED deployment continues. A Forge run can fail before transaction zero
/// (compiler, RPC, signer or script error): then no transaction of this attempt exists and there is
/// no broadcast artifact to resume, and a --resume-only rule would wedge the channel in PREPARED
/// for good, even after the failing script is fixed. The broadcaster's own nonce separates the
/// cases: while both its mined and its pending nonce still equal the pinned start nonce, nothing at
/// or after that nonce was sent, so a fresh run starts at the SAME nonce and creates the same
/// addresses the intent pinned. Once the nonce has moved, transactions may belong to this attempt
/// and only the validated --resume may continue. A nonce below the pin is inconsistent with the
/// PREPARED write and fails closed.
pub(crate) fn prepared_retry_mode(
    latest_nonce: u64,
    pending_nonce: u64,
    start_nonce: u64,
) -> Result<RealSettlementDeployMode, String> {
    if latest_nonce < start_nonce || pending_nonce < latest_nonce {
        return Err(format!(
            "broadcaster nonce (latest {latest_nonce}, pending {pending_nonce}) is below the \
             pinned start nonce {start_nonce}; refusing to guess which transactions were sent"
        ));
    }
    if latest_nonce == start_nonce && pending_nonce == start_nonce {
        return Ok(RealSettlementDeployMode::Fresh);
    }
    Ok(RealSettlementDeployMode::Resume)
}

/// Production phase 1.  The nonce/chain/signer/artifact identity is included in the SAME fsynced
/// write that pauses delegate joins for the deployment, so there is no state in which transactions
/// may have started but a retry is still allowed to invent a new Foundry run.
pub(crate) fn prepare_real_settlement_binding(
    rpc: &str,
    contracts_dir: &Path,
    state: &mut CliState,
    reg: &serde_json::Value,
    rollup: &str,
    chain_id: u64,
    broadcaster: &str,
) -> RealSettlementDeployMode {
    let (participant_root, participant_count) = staged_settlement_identity(reg);
    let state_digest = state.snapshot.state.digest;

    if let Some(existing) = &state.settlement_binding {
        let same_binding = existing.channel_id == channel_id_env()
            && existing.snapshot_state_digest == state_digest
            && existing.participant_root == participant_root
            && existing.participant_count == participant_count
            && strip0x(&existing.rollup).eq_ignore_ascii_case(&strip0x(rollup));
        if !same_binding {
            die(
                "settlement PREPARED identity differs from the live snapshot/rollup; refusing to \
                 resume or create a replacement deployment",
            );
        }
        if existing.status == SettlementBindingStatus::Active {
            die("settlement binding is already ACTIVE in cli_state.json");
        }
        let persisted = existing.deployment.clone().unwrap_or_else(|| {
            die(
                "real-chain settlement is PREPARED but has no broadcast recovery identity. \
                 Refusing a fresh forge run: transactions may already have been sent. Operator \
                 migration must reconcile the chain and the original broadcast artifact.",
            )
        });
        let expected = expected_settlement_deployment_intent(
            contracts_dir,
            chain_id,
            broadcaster,
            persisted.start_nonce,
            persisted.start_block,
            rollup,
            state_digest,
            reg,
        )
        .unwrap_or_else(|e| die(e));
        let mode = prepared_retry_mode(
            read_account_nonce(rpc, broadcaster, "latest"),
            read_account_nonce(rpc, broadcaster, "pending"),
            persisted.start_nonce,
        )
        .unwrap_or_else(|e| die(format!("cannot resume settlement deployment: {e}")));
        if mode == RealSettlementDeployMode::Resume {
            // Transactions may belong to the pinned attempt: only its exact identity may continue.
            return settlement_deploy_mode_for_intent(true, Some(&persisted), &expected)
                .unwrap_or_else(|e| die(format!("cannot resume settlement deployment: {e}")));
        }
        // Nothing was sent since the pin, so no transaction is bound to the old plan. Re-pin the
        // plan (script, fixtures, record) at the SAME start nonce/block before the fresh run; the
        // channel identity was already required to match above, and the chain/signer/late adapter
        // must still be the pinned ones.
        if expected.chain_id != persisted.chain_id
            || !expected
                .broadcaster
                .eq_ignore_ascii_case(&persisted.broadcaster)
            || !expected
                .late_incoming_verifier
                .eq_ignore_ascii_case(&persisted.late_incoming_verifier)
            || !expected
                .late_deposit_verifier
                .eq_ignore_ascii_case(&persisted.late_deposit_verifier)
        {
            die(format!(
                "cannot restart settlement deployment: persisted identity {persisted:?} names a \
                 different chain, broadcaster, late-incoming or late-deposit adapter than this run {expected:?}"
            ));
        }
        if expected != persisted {
            eprintln!(
                "[deploy-settlement] nothing was sent since start nonce {}; re-pinning the plan \
                 digest {:?} -> {:?}",
                persisted.start_nonce, persisted.plan_digest, expected.plan_digest
            );
            if let Some(binding) = state.settlement_binding.as_mut() {
                binding.deployment = Some(expected);
            }
            save_state(state);
        }
        RealSettlementDeployMode::Fresh
    } else {
        let latest_nonce = read_account_nonce(rpc, broadcaster, "latest");
        let pending_nonce = read_account_nonce(rpc, broadcaster, "pending");
        if latest_nonce != pending_nonce {
            die(format!(
                "settlement broadcaster {broadcaster} has outstanding transactions \
                 (latest nonce {latest_nonce}, pending nonce {pending_nonce}); refusing to pin an \
                 ambiguous Foundry start nonce"
            ));
        }
        let deployment_start = read_durable_l1_checkpoint(rpc, chain_id);
        require_stable_durable_l1_checkpoint(rpc, &deployment_start);
        let deployment = expected_settlement_deployment_intent(
            contracts_dir,
            chain_id,
            broadcaster,
            latest_nonce,
            deployment_start.block_number,
            rollup,
            state_digest,
            reg,
        )
        .unwrap_or_else(|e| die(e));
        debug_assert_eq!(
            settlement_deploy_mode_for_intent(false, None, &deployment),
            Ok(RealSettlementDeployMode::Fresh)
        );
        state.settlement_binding = Some(SettlementBinding {
            status: SettlementBindingStatus::Prepared,
            channel_id: channel_id_env(),
            snapshot_state_digest: state_digest,
            participant_root,
            participant_count,
            rollup: rollup.to_string(),
            verifier: None,
            manager: None,
            materializer: None,
            deployment: Some(deployment),
            activation_checkpoint: None,
            runtime_code_hashes: None,
        });
        save_state(state);
        RealSettlementDeployMode::Fresh
    }
}

pub(crate) fn settlement_artifact_string<'a>(
    value: &'a serde_json::Value,
    key: &str,
    what: &str,
) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("{what} has no string field {key:?}"))
}

pub(crate) fn settlement_artifact_args<'a>(
    tx: &'a serde_json::Value,
    what: &str,
) -> Result<Vec<&'a str>, String> {
    tx.get("arguments")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("{what} has no arguments array"))?
        .iter()
        .enumerate()
        .map(|(i, value)| {
            value
                .as_str()
                .ok_or_else(|| format!("{what} argument {i} is not a string"))
        })
        .collect()
}

pub(crate) fn normalize_abi_text(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

pub(crate) fn abi_array(values: &[String]) -> String {
    format!("[{}]", values.join(","))
}

pub(crate) fn cast_encode_settlement_calldata(
    function: &str,
    args: &[&str],
) -> Result<String, String> {
    let output = Command::new("cast")
        .arg("calldata")
        .arg(function)
        .args(args)
        .output()
        .map_err(|e| format!("start `cast calldata` for {function}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "`cast calldata` rejected Foundry metadata for {function}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub(crate) fn cast_encode_settlement_constructor(args: &[&str]) -> Result<String, String> {
    const SIGNATURE: &str = "constructor(bytes4,uint8,bytes32,uint32,bytes32,uint64,uint256,uint256,address,address,address,(bytes32,address)[])";
    let output = Command::new("cast")
        .arg("abi-encode")
        .arg(SIGNATURE)
        .args(args)
        .output()
        .map_err(|e| format!("start `cast abi-encode` for settlement manager: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "`cast abi-encode` rejected manager constructor metadata: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub(crate) fn cast_encode_materializer_constructor(
    rollup: &str,
    backing_adapter: &str,
    late_adapter: &str,
    late_deposit_adapter: &str,
) -> Result<String, String> {
    const SIGNATURE: &str = "constructor(address,address,address,address)";
    let output = Command::new("cast")
        .arg("abi-encode")
        .arg(SIGNATURE)
        .arg(rollup)
        .arg(backing_adapter)
        .arg(late_adapter)
        .arg(late_deposit_adapter)
        .output()
        .map_err(|e| format!("start `cast abi-encode` for close-funding materializer: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "`cast abi-encode` rejected close-funding materializer constructor metadata: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SettlementMleV2ConfigPin {
    pub(crate) label: &'static str,
    pub(crate) file: &'static str,
    pub(crate) preprocessed_root: Bytes32,
    pub(crate) whir_protocol_id: [u8; 64],
    pub(crate) whir_session_id: Bytes32,
    pub(crate) circuit_digest: [u64; 4],
    pub(crate) circuit_config_digest: Bytes32,
    pub(crate) whir_parameters_digest: Bytes32,
    pub(crate) verification_config_digest: Bytes32,
    /// Exact `abi.encode(MleVerifierV2.VerificationConfig)` bytes from the config-only fixture.
    pub(crate) verification_config_abi: Vec<u8>,
}

pub(crate) fn settlement_config_string<'a>(
    value: &'a serde_json::Value,
    pointer: &str,
    what: &str,
) -> Result<&'a str, String> {
    value
        .pointer(pointer)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("{what} has no string at {pointer}"))
}

pub(crate) fn settlement_config_u64(
    value: &serde_json::Value,
    pointer: &str,
    what: &str,
) -> Result<u64, String> {
    value
        .pointer(pointer)
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("{what} has no u64 at {pointer}"))
}

pub(crate) fn settlement_config_canonical_hex(
    value: &str,
    byte_len: usize,
    what: &str,
) -> Result<Vec<u8>, String> {
    let body = value
        .strip_prefix("0x")
        .ok_or_else(|| format!("{what} is not canonical 0x-prefixed hex"))?;
    if body.len() != byte_len.saturating_mul(2)
        || !body
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(format!(
            "{what} is not canonical lowercase hex of exactly {byte_len} bytes"
        ));
    }
    hex::decode(body).map_err(|error| format!("decode {what}: {error}"))
}

pub(crate) fn settlement_config_bytes32(value: &str, what: &str) -> Result<Bytes32, String> {
    let bytes = settlement_config_canonical_hex(value, 32, what)?;
    Bytes32::from_bytes_be(&bytes).map_err(|error| format!("construct {what}: {error:?}"))
}

pub(crate) fn parse_settlement_mle_v2_config_pin(
    value: &serde_json::Value,
    label: &'static str,
    file: &'static str,
) -> Result<SettlementMleV2ConfigPin, String> {
    let what = format!("{label} MLE wire-v3 config fixture {file}");
    // Fail before constructing any broadcast plan unless every redundant JSON
    // view describes one canonical current-generation deployment config. The
    // Solidity FixtureLib repeats these checks, but it may only be reached
    // after an earlier deployment transaction has already been broadcast.
    let strict: MleVerifierV2ConfigFixture = serde_json::from_value(value.clone())
        .map_err(|error| format!("{what} is not the strict config schema: {error}"))?;
    strict
        .validate_self_consistency()
        .map_err(|error| format!("{what} is internally inconsistent: {error}"))?;
    if settlement_config_string(value, "/schema", &what)? != "plonky2-mle-v3-solidity-config"
        || settlement_config_u64(value, "/schemaVersion", &what)? != 3
        || settlement_config_u64(value, "/protocolVersion", &what)? != 3
        || settlement_config_u64(value, "/whirPowBits", &what)?
            != plonky2_mle::protocol_schema_v2::WHIR_POW_BITS_V2 as u64
        || settlement_config_string(value, "/compactProofEncoding", &what)? != "MLEWHIR3"
    {
        return Err(format!(
            "{what} is not the canonical current-PoW protocol-v3 config schema"
        ));
    }

    let pinned = |field: &str| format!("/pinnedVerifier/{field}");
    let preprocessed_root = settlement_config_bytes32(
        settlement_config_string(value, &pinned("preprocessedCommitmentRoot"), &what)?,
        &format!("{what} preprocessed commitment root"),
    )?;
    let whir_session_id = settlement_config_bytes32(
        settlement_config_string(value, &pinned("whirSessionId"), &what)?,
        &format!("{what} WHIR session id"),
    )?;
    let circuit_config_digest = settlement_config_bytes32(
        settlement_config_string(value, &pinned("circuitConfigDigest"), &what)?,
        &format!("{what} circuit-config digest"),
    )?;
    let whir_parameters_digest = settlement_config_bytes32(
        settlement_config_string(value, &pinned("whirParametersDigest"), &what)?,
        &format!("{what} WHIR-parameters digest"),
    )?;
    let verification_config_digest = settlement_config_bytes32(
        settlement_config_string(value, &pinned("verificationConfigDigest"), &what)?,
        &format!("{what} verification-config digest"),
    )?;

    let protocol_bytes = settlement_config_canonical_hex(
        settlement_config_string(value, &pinned("whirProtocolId"), &what)?,
        64,
        &format!("{what} WHIR protocol id"),
    )?;
    let mut whir_protocol_id = [0u8; 64];
    whir_protocol_id.copy_from_slice(&protocol_bytes);

    let digest_values = value
        .pointer(&pinned("circuitDigest"))
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("{what} has no pinned four-limb circuit digest"))?;
    if digest_values.len() != 4 {
        return Err(format!("{what} circuit digest is not four limbs"));
    }
    let mut circuit_digest = [0u64; 4];
    for (index, encoded) in digest_values.iter().enumerate() {
        let encoded = encoded
            .as_str()
            .ok_or_else(|| format!("{what} circuit digest limb {index} is not a string"))?;
        let bytes = settlement_config_canonical_hex(
            encoded,
            8,
            &format!("{what} circuit digest limb {index}"),
        )?;
        circuit_digest[index] = u64::from_be_bytes(
            bytes
                .try_into()
                .map_err(|_| format!("{what} circuit digest limb {index} is not eight bytes"))?,
        );
    }

    if settlement_config_string(value, "/solidityAbiVerificationConfig/encoding", &what)?
        != "abi.encode(MleVerifierV2.VerificationConfig)"
    {
        return Err(format!(
            "{what} has the wrong verification-config ABI encoding"
        ));
    }
    let recorded_len =
        settlement_config_u64(value, "/solidityAbiVerificationConfig/byteLength", &what)?;
    let encoded_config =
        settlement_config_string(value, "/solidityAbiVerificationConfig/bytes", &what)?;
    let body = encoded_config
        .strip_prefix("0x")
        .ok_or_else(|| format!("{what} config bytes are not 0x-prefixed"))?;
    let byte_len = body.len() / 2;
    if body.len() % 2 != 0 || recorded_len != byte_len as u64 {
        return Err(format!(
            "{what} verification-config byte length is inconsistent"
        ));
    }
    if byte_len > SETTLEMENT_BROADCAST_ARTIFACT_MAX_BYTES as usize {
        return Err(format!(
            "{what} verification config exceeds the local safety limit"
        ));
    }
    let verification_config_abi = settlement_config_canonical_hex(
        encoded_config,
        byte_len,
        &format!("{what} verification-config ABI"),
    )?;
    if verification_config_abi.len() < 32
        || verification_config_abi[..31].iter().any(|byte| *byte != 0)
        || verification_config_abi[31] != 32
    {
        return Err(format!(
            "{what} is not a canonical abi.encode(dynamic VerificationConfig) value"
        ));
    }
    let observed_digest = Bytes32::from_bytes_be(&keccak_hash::keccak(&verification_config_abi).0)
        .map_err(|error| format!("construct {what} config digest: {error:?}"))?;
    let recorded_digest = settlement_config_bytes32(
        settlement_config_string(value, "/solidityAbiVerificationConfig/keccak256", &what)?,
        &format!("{what} recorded config digest"),
    )?;
    if observed_digest != recorded_digest || observed_digest != verification_config_digest {
        return Err(format!(
            "{what} verification-config bytes, recorded hash, and pinned hash disagree"
        ));
    }

    Ok(SettlementMleV2ConfigPin {
        label,
        file,
        preprocessed_root,
        whir_protocol_id,
        whir_session_id,
        circuit_digest,
        circuit_config_digest,
        whir_parameters_digest,
        verification_config_digest,
        verification_config_abi,
    })
}

pub(crate) fn load_settlement_mle_v2_config_pins(
    contracts_dir: &Path,
) -> Result<[SettlementMleV2ConfigPin; 4], String> {
    let mut pins = Vec::with_capacity(SETTLEMENT_MLE_V2_CONFIGS.len());
    for (label, file) in SETTLEMENT_MLE_V2_CONFIGS {
        pins.push(load_mle_v2_config_pin(contracts_dir, label, file)?);
    }
    pins.try_into()
        .map_err(|_| "internal MLE v2 config pin count mismatch".to_string())
}

pub(crate) fn load_mle_v2_config_pin(
    contracts_dir: &Path,
    label: &'static str,
    file: &'static str,
) -> Result<SettlementMleV2ConfigPin, String> {
    load_mle_v2_config_pin_at(&contracts_dir.join("test/data").join(file), label, file)
}

pub(crate) fn load_mle_v2_config_pin_at(
    path: &Path,
    label: &'static str,
    file: &'static str,
) -> Result<SettlementMleV2ConfigPin, String> {
    let bytes = fs::read(path)
        .map_err(|error| format!("read MLE v2 config {}: {error}", path.display()))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|error| format!("MLE v2 config {} is not UTF-8: {error}", path.display()))?;
    MleVerifierV2ConfigFixture::from_canonical_json(text).map_err(|error| {
        format!(
            "MLE v2 config {} is not canonical or self-consistent: {error}",
            path.display()
        )
    })?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("parse MLE v2 config {}: {error}", path.display()))?;
    parse_settlement_mle_v2_config_pin(&value, label, file)
}

/// `validity_config` replaces the validity fixture (see `rollup_validity_config_path`).
pub(crate) fn load_rollup_mle_v2_config_pins(
    contracts_dir: &Path,
    validity_config: Option<&Path>,
) -> Result<[SettlementMleV2ConfigPin; 2], String> {
    let mut pins = Vec::with_capacity(ROLLUP_MLE_V2_CONFIGS.len());
    for (label, _, file) in ROLLUP_MLE_V2_CONFIGS {
        pins.push(match (label, validity_config) {
            ("validity", Some(path)) => {
                load_mle_v2_config_pin_at(path, label, ROLLUP_VALIDITY_CONFIG_LABEL)?
            }
            _ => load_mle_v2_config_pin(contracts_dir, label, file)?,
        });
    }
    pins.try_into()
        .map_err(|_| "internal rollup MLE v2 config pin count mismatch".to_string())
}

pub(crate) fn push_abi_u64_word(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&[0u8; 24]);
    output.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn push_abi_address_word(
    output: &mut Vec<u8>,
    value: &str,
    what: &str,
) -> Result<(), String> {
    let address = Address::from_hex(value).map_err(|error| format!("{what}: {error:?}"))?;
    output.extend_from_slice(&[0u8; 12]);
    output.extend_from_slice(&address.to_bytes_be());
    Ok(())
}

pub(crate) fn expected_mle_v2_core_constructor(
    chain_id: u64,
    pin: &SettlementMleV2ConfigPin,
) -> Vec<u8> {
    // Static head: chain, root, protocol[2], session, digest[4], dynamic-config offset = 10 words.
    let mut encoded = Vec::with_capacity(320 + pin.verification_config_abi.len() - 32);
    push_abi_u64_word(&mut encoded, chain_id);
    encoded.extend_from_slice(&pin.preprocessed_root.to_bytes_be());
    encoded.extend_from_slice(&pin.whir_protocol_id);
    encoded.extend_from_slice(&pin.whir_session_id.to_bytes_be());
    for limb in pin.circuit_digest {
        push_abi_u64_word(&mut encoded, limb);
    }
    push_abi_u64_word(&mut encoded, 320);
    encoded.extend_from_slice(&pin.verification_config_abi[32..]);
    encoded
}

pub(crate) fn expected_mle_v2_adapter_constructor(
    core: &str,
    pin: &SettlementMleV2ConfigPin,
) -> Result<Vec<u8>, String> {
    // Static head: core address and dynamic-config offset = 2 words.
    let mut encoded = Vec::with_capacity(64 + pin.verification_config_abi.len() - 32);
    push_abi_address_word(&mut encoded, core, "pinned-v2 adapter core")?;
    push_abi_u64_word(&mut encoded, 64);
    encoded.extend_from_slice(&pin.verification_config_abi[32..]);
    Ok(encoded)
}

pub(crate) fn expected_settlement_verifier_constructor(
    adapters: &[String; 4],
) -> Result<Vec<u8>, String> {
    let mut encoded = Vec::with_capacity(128);
    for (index, adapter) in adapters.iter().enumerate() {
        push_abi_address_word(
            &mut encoded,
            adapter,
            &format!("settlement verifier adapter {index}"),
        )?;
    }
    Ok(encoded)
}

pub(crate) fn validate_settlement_creation_input_suffix(
    tx: &serde_json::Value,
    expected: &[u8],
    what: &str,
) -> Result<(), String> {
    let input = tx
        .get("transaction")
        .and_then(|value| value.get("input"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("{what} has no transaction.input"))?;
    let body = input
        .strip_prefix("0x")
        .ok_or_else(|| format!("{what} transaction.input is not 0x-prefixed"))?;
    if body.len() % 2 != 0 || !body.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("{what} transaction.input is malformed hex"));
    }
    let bytes = hex::decode(body).map_err(|error| format!("decode {what} input: {error}"))?;
    if bytes.len() < expected.len() || !bytes.ends_with(expected) {
        return Err(format!(
            "{what} creation input does not end in the config-pinned constructor ABI"
        ));
    }
    Ok(())
}

pub(crate) fn validate_settlement_call_input(
    tx: &serde_json::Value,
    what: &str,
) -> Result<(), String> {
    let function = settlement_artifact_string(tx, "function", what)?;
    let args = settlement_artifact_args(tx, what)?;
    let expected = cast_encode_settlement_calldata(function, &args)?;
    let actual = tx
        .get("transaction")
        .and_then(|value| value.get("input"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("{what} has no transaction.input"))?;
    if !strip0x(actual).eq_ignore_ascii_case(&strip0x(&expected)) {
        return Err(format!(
            "{what} calldata does not encode its inspected function/arguments"
        ));
    }
    Ok(())
}

pub(crate) fn settlement_reg_string_vec(
    reg: &serde_json::Value,
    key: &str,
    expected_len: usize,
) -> Result<Vec<String>, String> {
    let values = reg
        .get(key)
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("staged record has no {key} array"))?;
    if values.len() != expected_len {
        return Err(format!(
            "staged record {key} length {} != active participant count {expected_len}",
            values.len()
        ));
    }
    values
        .iter()
        .enumerate()
        .map(|(i, value)| {
            value
                .as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("staged record {key}[{i}] is not a string"))
        })
        .collect()
}

pub(crate) fn settlement_artifact_contract_address(
    tx: &serde_json::Value,
    what: &str,
) -> Result<String, String> {
    let raw = settlement_artifact_string(tx, "contractAddress", what)?;
    let address = Address::from_hex(raw).map_err(|e| format!("{what} contract address: {e:?}"))?;
    if address == Address::default() {
        return Err(format!("{what} has the zero contract address"));
    }
    Ok(address.to_hex())
}

pub(crate) fn validate_settlement_tx_shape(
    tx: &serde_json::Value,
    expected_type: &str,
    expected_contract: &str,
    expected_function_prefix: Option<&str>,
    what: &str,
) -> Result<(), String> {
    if settlement_artifact_string(tx, "transactionType", what)? != expected_type {
        return Err(format!("{what} is not a {expected_type} transaction"));
    }
    // `contractName` is Foundry's label, not an authority. It names every contract the run
    // created, but a CALL into a contract created elsewhere (the existing rollup a settlement
    // stack attaches to) carries null. The CALL's target (`validate_settlement_call_target`) and
    // its re-encoded calldata (`validate_settlement_call_input`) are what bind it.
    let label_optional = expected_type == "CALL"
        && tx
            .get("contractName")
            .is_some_and(serde_json::Value::is_null);
    if !label_optional && settlement_artifact_string(tx, "contractName", what)? != expected_contract
    {
        return Err(format!("{what} is not for {expected_contract}"));
    }
    if let Some(prefix) = expected_function_prefix {
        let function = settlement_artifact_string(tx, "function", what)?;
        if !function.starts_with(prefix) || !function.ends_with(')') {
            return Err(format!("{what} has unexpected function {function:?}"));
        }
    }
    Ok(())
}

pub(crate) fn validate_settlement_call_target(
    tx: &serde_json::Value,
    expected: &str,
    what: &str,
) -> Result<(), String> {
    let transaction = tx
        .get("transaction")
        .ok_or_else(|| format!("{what} has no transaction object"))?;
    let to = settlement_artifact_string(transaction, "to", what)?;
    let annotated = settlement_artifact_string(tx, "contractAddress", what)?;
    if !strip0x(to).eq_ignore_ascii_case(&strip0x(expected))
        || !strip0x(annotated).eq_ignore_ascii_case(&strip0x(expected))
    {
        return Err(format!(
            "{what} targets to={to}, contractAddress={annotated}; expected {expected}"
        ));
    }
    Ok(())
}

/// Validate one `MleVerifierV2` core CREATE followed by its `PinnedMleVerifierV2` adapter CREATE
/// against a config-only fixture pin; returns `(core, adapter)`.
pub(crate) fn validate_settlement_mle_v2_pair(
    core_tx: &serde_json::Value,
    adapter_tx: &serde_json::Value,
    chain_id: u64,
    pin: &SettlementMleV2ConfigPin,
) -> Result<(String, String), String> {
    let core_what = format!("{} MleVerifierV2 core deploy", pin.label);
    let adapter_what = format!("{} PinnedMleVerifierV2 adapter deploy", pin.label);

    validate_settlement_tx_shape(core_tx, "CREATE", "MleVerifierV2", None, &core_what)?;
    let core_address = settlement_artifact_contract_address(core_tx, &core_what)?;
    let core_args = settlement_artifact_args(core_tx, &core_what)?;
    let expected_protocol = format!(
        "[0x{},0x{}]",
        hex::encode(&pin.whir_protocol_id[..32]),
        hex::encode(&pin.whir_protocol_id[32..])
    );
    let expected_circuit_digest = format!(
        "[{},{},{},{}]",
        pin.circuit_digest[0], pin.circuit_digest[1], pin.circuit_digest[2], pin.circuit_digest[3]
    );
    if core_args.len() != 6
        || json_u64_quantity(
            &serde_json::Value::String(core_args.first().copied().unwrap_or_default().into()),
            &format!("{core_what} chain id"),
        )? != chain_id
        || normalize_abi_text(core_args[1]) != normalize_abi_text(&pin.preprocessed_root.to_hex())
        || normalize_abi_text(core_args[2]) != normalize_abi_text(&expected_protocol)
        || normalize_abi_text(core_args[3]) != normalize_abi_text(&pin.whir_session_id.to_hex())
        || normalize_abi_text(core_args[4]) != normalize_abi_text(&expected_circuit_digest)
    {
        return Err(format!(
            "{core_what} constructor metadata does not match {}",
            pin.file
        ));
    }
    validate_settlement_creation_input_suffix(
        core_tx,
        &expected_mle_v2_core_constructor(chain_id, pin),
        &core_what,
    )?;

    validate_settlement_tx_shape(
        adapter_tx,
        "CREATE",
        "PinnedMleVerifierV2",
        None,
        &adapter_what,
    )?;
    let adapter_address = settlement_artifact_contract_address(adapter_tx, &adapter_what)?;
    let adapter_args = settlement_artifact_args(adapter_tx, &adapter_what)?;
    if adapter_args.len() != 2
        || !strip0x(adapter_args[0]).eq_ignore_ascii_case(&strip0x(&core_address))
        || normalize_abi_text(adapter_args[1]) != normalize_abi_text(core_args[5])
    {
        return Err(format!(
            "{adapter_what} metadata is not bound to its immediately preceding core/config"
        ));
    }
    validate_settlement_creation_input_suffix(
        adapter_tx,
        &expected_mle_v2_adapter_constructor(&core_address, pin)?,
        &adapter_what,
    )?;
    Ok((core_address, adapter_address))
}

/// Validate the complete semantic transaction plan and also re-encode every CALL from Foundry's
/// inspected metadata.  This closes the dangerous gap where a forged/stale JSON annotation says
/// "register this channel" while `transaction.input` actually registers another one.
///
/// Existing-rollup branch of `DeployCloseCli.s.sol`, exactly (after any CREATE2 library prelude):
///   0 CloseAssetBacking MleVerifierV2 core        (from the staged bundle config)
///   1 CloseAssetBacking PinnedMleVerifierV2 adapter
///   2 CloseFundingMaterializer(rollup, backing adapter)
///   3..=10 4 x (MleVerifierV2 core, PinnedMleVerifierV2 adapter): close, withdrawal claim,
///          post-close claim, cancel close
///   11 ChannelSettlementVerifier(4 adapters)
///   12 IntmaxRollup.registerChannel
///   13 ChannelSettlementManager
///   14 IntmaxRollup.registerSettlementManager
/// There are no mutable VK initializers: every verifier binding is a constructor argument.
/// The first stack's materializer CREATE: its constructor must bind the backing rollup, the
/// CloseAssetBacking adapter created immediately before it, and the pinned late-incoming and
/// late-deposit adapters.
pub(crate) fn validate_created_materializer(
    tx: &serde_json::Value,
    rollup: &str,
    backing_mle_adapter: &str,
    late_incoming_verifier: &str,
    late_deposit_verifier: &str,
) -> Result<String, String> {
    validate_settlement_tx_shape(
        tx,
        "CREATE",
        "CloseFundingMaterializer",
        None,
        "close-funding materializer deploy",
    )?;
    let materializer =
        settlement_artifact_contract_address(tx, "close-funding materializer deploy")?;
    // Constructor arguments are checked against the creation input that was actually sent, never
    // against Foundry's `arguments`: that field is a best-effort decode which locates the argument
    // bytes by matching a compiled artifact, and it sliced this constructor two words early on a
    // real Sepolia deployment whose on-chain bindings were correct. For static-argument
    // constructors the initcode suffix is the complete, exact ABI encoding.
    let encoded_materializer_constructor = cast_encode_materializer_constructor(
        rollup,
        backing_mle_adapter,
        late_incoming_verifier,
        late_deposit_verifier,
    )?;
    let materializer_input = tx
        .get("transaction")
        .and_then(|value| value.get("input"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "close-funding materializer deploy has no transaction.input".to_string())?;
    if !strip0x(materializer_input).ends_with(&strip0x(&encoded_materializer_constructor)) {
        return Err(
            "close-funding materializer is not bound to the backing rollup, the CloseAssetBacking \
             adapter created by this run and the pinned late-incoming and late-deposit adapters: \
             its creation input does not end in that constructor ABI"
                .to_string(),
        );
    }
    Ok(materializer)
}

pub(crate) fn validate_settlement_broadcast_value(
    artifact: &serde_json::Value,
    intent: &SettlementDeploymentIntent,
    reg: &serde_json::Value,
    rollup: &str,
    mle_v2_pins: &[SettlementMleV2ConfigPin; 4],
    backing_pin: &SettlementMleV2ConfigPin,
    reused: Option<&ReusedCloseFunding>,
) -> Result<SettlementBroadcastAddresses, String> {
    if reused.is_some() == intent.existing_settlement_manager.is_empty() {
        return Err(
            "the reused close-funding materializer does not match the pinned deployment intent"
                .to_string(),
        );
    }
    let artifact_chain = artifact
        .get("chain")
        .ok_or_else(|| "broadcast artifact has no chain".to_string())?;
    if json_u64_quantity(artifact_chain, "broadcast chain")? != intent.chain_id {
        return Err(format!(
            "broadcast artifact chain does not match pinned chain {}",
            intent.chain_id
        ));
    }
    let transactions = artifact
        .get("transactions")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "broadcast artifact has no transactions array".to_string())?;

    for (i, tx) in transactions.iter().enumerate() {
        let what = format!("broadcast transaction {i}");
        let transaction = tx
            .get("transaction")
            .ok_or_else(|| format!("{what} has no transaction object"))?;
        let from = settlement_artifact_string(transaction, "from", &what)?;
        if !strip0x(from).eq_ignore_ascii_case(&strip0x(&intent.broadcaster)) {
            return Err(format!(
                "{what} sender {from} != pinned broadcaster {}",
                intent.broadcaster
            ));
        }
        let nonce = transaction
            .get("nonce")
            .ok_or_else(|| format!("{what} has no nonce"))?;
        let nonce = json_u64_quantity(nonce, &format!("{what} nonce"))?;
        let expected_nonce = intent
            .start_nonce
            .checked_add(i as u64)
            .ok_or_else(|| "broadcast nonce overflow".to_string())?;
        if nonce != expected_nonce {
            return Err(format!(
                "{what} nonce {nonce} != pinned contiguous nonce {expected_nonce}"
            ));
        }
        let tx_chain = transaction
            .get("chainId")
            .ok_or_else(|| format!("{what} has no chainId"))?;
        if json_u64_quantity(tx_chain, &format!("{what} chainId"))? != intent.chain_id {
            return Err(format!("{what} chainId differs from the pinned chain"));
        }
        if transaction
            .get("value")
            .map(|value| json_u64_quantity(value, &format!("{what} value")))
            .transpose()?
            .unwrap_or(0)
            != 0
        {
            return Err(format!("{what} unexpectedly transfers native value"));
        }
    }

    // Solidity libraries may already exist at their deterministic CREATE2 addresses, so Foundry
    // may emit any subset of the six exact linked libraries. No other prelude is permitted.
    let mut core_start = 0usize;
    let mut libraries = HashSet::new();
    while core_start < transactions.len()
        && transactions[core_start]["transactionType"].as_str() == Some("CREATE2")
    {
        let tx = &transactions[core_start];
        let what = format!("broadcast transaction {core_start}");
        let name = settlement_artifact_string(tx, "contractName", &what)?;
        if !matches!(
            name,
            "CanonicalWhirProfileV2"
                | "CircuitConfigV2"
                | "OuterLogupExt3Verifier"
                | "Plonky2GateEvaluatorExt3"
                | "PoseidonPublicInputsHash"
                | "SpongefishWhirVerify"
        ) || !libraries.insert(name)
        {
            return Err(format!(
                "{what} is an unexpected/duplicate CREATE2 library {name}"
            ));
        }
        let transaction = tx
            .get("transaction")
            .ok_or_else(|| format!("{what} has no transaction object"))?;
        let to = settlement_artifact_string(transaction, "to", &what)?;
        if strip0x(to) != "4e59b44847b379578588920ca78fbf26c0b4956c" {
            return Err(format!(
                "{what} does not use the canonical CREATE2 deployer"
            ));
        }
        settlement_artifact_contract_address(tx, &what)?;
        core_start += 1;
    }
    // The first stack on a rollup creates the CloseAssetBacking core/adapter and the materializer
    // (3 CREATEs); a later channel reuses them and the rest of the layout shifts down by 3.
    let close_funding_creates: usize = if reused.is_some() { 0 } else { 3 };
    let core_transaction_count = close_funding_creates + 12;
    if transactions.len() != core_start + core_transaction_count {
        return Err(format!(
            "broadcast artifact has {} core transactions after {core_start} library creates; \
             expected exactly {core_transaction_count}",
            transactions.len().saturating_sub(core_start)
        ));
    }
    let core = &transactions[core_start..];
    let at = |index: usize| &core[close_funding_creates + index];
    let (backing_mle_core, backing_mle_adapter, materializer) = match reused {
        Some(reused) => (
            reused.backing_mle_core.clone(),
            reused.backing_mle_adapter.clone(),
            reused.materializer.clone(),
        ),
        None => {
            let (backing_mle_core, backing_mle_adapter) =
                validate_settlement_mle_v2_pair(&core[0], &core[1], intent.chain_id, backing_pin)?;
            let materializer = validate_created_materializer(
                &core[2],
                rollup,
                &backing_mle_adapter,
                &intent.late_incoming_verifier,
                &intent.late_deposit_verifier,
            )?;
            (backing_mle_core, backing_mle_adapter, materializer)
        }
    };
    let mut mle_v2_cores = Vec::with_capacity(4);
    let mut mle_v2_adapters = Vec::with_capacity(4);
    for (index, pin) in mle_v2_pins.iter().enumerate() {
        let (core_address, adapter_address) = validate_settlement_mle_v2_pair(
            at(2 * index),
            at(1 + 2 * index),
            intent.chain_id,
            pin,
        )?;
        mle_v2_cores.push(core_address);
        mle_v2_adapters.push(adapter_address);
    }
    let mle_v2_cores: [String; 4] = mle_v2_cores
        .try_into()
        .map_err(|_| "internal MLE v2 core count mismatch".to_string())?;
    let mle_v2_adapters: [String; 4] = mle_v2_adapters
        .try_into()
        .map_err(|_| "internal MLE v2 adapter count mismatch".to_string())?;

    validate_settlement_tx_shape(
        at(8),
        "CREATE",
        "ChannelSettlementVerifier",
        None,
        "settlement verifier deploy",
    )?;
    let verifier = settlement_artifact_contract_address(at(8), "settlement verifier deploy")?;
    // The four ordered adapters, from the creation input itself (see the materializer).
    validate_settlement_creation_input_suffix(
        at(8),
        &expected_settlement_verifier_constructor(&mle_v2_adapters)?,
        "settlement verifier deploy",
    )?;

    let member_count = reg["member_count"]
        .as_u64()
        .and_then(|value| usize::try_from(value).ok())
        .ok_or_else(|| "staged record member_count is invalid".to_string())?;
    let delegate_count = reg["active_delegate_count"]
        .as_u64()
        .and_then(|value| usize::try_from(value).ok())
        .ok_or_else(|| "staged record active_delegate_count is invalid".to_string())?;
    let active_count = member_count
        .checked_add(delegate_count)
        .ok_or_else(|| "staged participant count overflow".to_string())?;
    let pk_gs = settlement_reg_string_vec(reg, "member_pk_gs", active_count)?;
    let pk_bs = settlement_reg_string_vec(reg, "member_pk_bs", active_count)?;
    let regev = settlement_reg_string_vec(reg, "regev_pk_digests", active_count)?;
    let recipients = settlement_reg_string_vec(reg, "recipients", active_count)?;
    if member_count == 0 || BP_SLOT as usize >= member_count {
        return Err("staged record has no valid block-proposer member".to_string());
    }

    let register = at(9);
    validate_settlement_tx_shape(
        register,
        "CALL",
        "IntmaxRollup",
        Some("registerChannel("),
        "registerChannel",
    )?;
    validate_settlement_call_target(register, rollup, "registerChannel")?;
    let register_args = settlement_artifact_args(register, "registerChannel")?;
    if register_args.len() != 7
        || json_u64_quantity(
            &serde_json::Value::String(register_args[0].to_string()),
            "registerChannel channel id",
        )? != reg["channel_id"]
            .as_u64()
            .ok_or_else(|| "staged channel_id is invalid".to_string())?
        || json_u64_quantity(
            &serde_json::Value::String(register_args[1].to_string()),
            "registerChannel bp slot",
        )? != BP_SLOT as u64
        || json_u64_quantity(
            &serde_json::Value::String(register_args[2].to_string()),
            "registerChannel delegate count",
        )? != 0
        || normalize_abi_text(register_args[3])
            != normalize_abi_text(&abi_array(&pk_gs[..member_count]))
        || normalize_abi_text(register_args[4])
            != normalize_abi_text(&abi_array(&pk_bs[..member_count]))
        || normalize_abi_text(register_args[5])
            != normalize_abi_text(&abi_array(&regev[..member_count]))
        || normalize_abi_text(register_args[6])
            != normalize_abi_text(&abi_array(&recipients[..member_count]))
    {
        return Err(
            "registerChannel does not carry the staged cosigner-only channel registration"
                .to_string(),
        );
    }
    validate_settlement_call_input(register, "registerChannel")?;

    let manager_deploy = at(10);
    validate_settlement_tx_shape(
        manager_deploy,
        "CREATE",
        "ChannelSettlementManager",
        None,
        "settlement manager deploy",
    )?;
    let manager =
        settlement_artifact_contract_address(manager_deploy, "settlement manager deploy")?;
    let mut deployed_addresses = HashSet::new();
    // A reused materializer/backing pair is not created here, but it still must not coincide with
    // any contract this run created.
    for address in [&materializer, &backing_mle_core, &backing_mle_adapter]
        .into_iter()
        .chain(mle_v2_cores.iter())
        .chain(mle_v2_adapters.iter())
        .chain([&verifier, &manager])
    {
        let normalized = strip0x(address).to_ascii_lowercase();
        if normalized == strip0x(rollup).to_ascii_lowercase()
            || !deployed_addresses.insert(normalized)
        {
            return Err(format!(
                "created deployment address {address} is reused by the rollup or another contract"
            ));
        }
    }
    let manager_args = settlement_artifact_args(manager_deploy, "settlement manager deploy")?;
    let expected_channel = format!(
        "0x{:08x}",
        reg["channel_id"]
            .as_u64()
            .ok_or_else(|| "staged channel_id is invalid".to_string())?
    );
    let expected_bindings = format!(
        "[{}]",
        pk_gs[..member_count]
            .iter()
            .zip(&recipients[..member_count])
            .map(|(pk_g, recipient)| format!("({pk_g},{recipient})"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let expected_root = reg["participant_root"]
        .as_str()
        .ok_or_else(|| "staged participant_root is invalid".to_string())?;
    if manager_args.len() != 12
        || normalize_abi_text(manager_args[0]) != normalize_abi_text(&expected_channel)
        || json_u64_quantity(
            &serde_json::Value::String(manager_args[1].to_string()),
            "manager bp slot",
        )? != BP_SLOT as u64
        || normalize_abi_text(manager_args[2]) != normalize_abi_text(&pk_gs[BP_SLOT as usize])
        || json_u64_quantity(
            &serde_json::Value::String(manager_args[3].to_string()),
            "manager delegate count",
        )? != delegate_count as u64
        || normalize_abi_text(manager_args[4]) != normalize_abi_text(expected_root)
        || json_u64_quantity(
            &serde_json::Value::String(manager_args[5].to_string()),
            "manager challenge period",
        )? != 86_400
        || json_u64_quantity(
            &serde_json::Value::String(manager_args[6].to_string()),
            "manager special-close penalty",
        )? != 0
        || json_u64_quantity(
            &serde_json::Value::String(manager_args[7].to_string()),
            "manager initial BP bond",
        )? != 0
        || !strip0x(manager_args[8]).eq_ignore_ascii_case(&strip0x(&verifier))
        || !strip0x(manager_args[9]).eq_ignore_ascii_case(&strip0x(rollup))
        || !strip0x(manager_args[10]).eq_ignore_ascii_case(&strip0x(&materializer))
        || normalize_abi_text(manager_args[11]) != normalize_abi_text(&expected_bindings)
    {
        return Err(
            "ChannelSettlementManager constructor does not match the pinned snapshot/root/count/rollup"
                .to_string(),
        );
    }
    let encoded_constructor = cast_encode_settlement_constructor(&manager_args)?;
    let manager_input = manager_deploy
        .get("transaction")
        .and_then(|value| value.get("input"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "manager deploy has no transaction.input".to_string())?;
    if !strip0x(manager_input).ends_with(&strip0x(&encoded_constructor)) {
        return Err(
            "manager creation input does not end in the inspected constructor ABI".to_string(),
        );
    }

    let register_manager = at(11);
    validate_settlement_tx_shape(
        register_manager,
        "CALL",
        "IntmaxRollup",
        Some("registerSettlementManager("),
        "registerSettlementManager",
    )?;
    validate_settlement_call_target(register_manager, rollup, "registerSettlementManager")?;
    let register_manager_args =
        settlement_artifact_args(register_manager, "registerSettlementManager")?;
    if register_manager_args.len() != 1
        || !strip0x(register_manager_args[0]).eq_ignore_ascii_case(&strip0x(&manager))
    {
        return Err(
            "registerSettlementManager does not register the manager created by this run"
                .to_string(),
        );
    }
    validate_settlement_call_input(register_manager, "registerSettlementManager")?;

    // Foundry writes the whole planned sequence before sending and fills each `hash` as it sends;
    // an unsent final registration is `null` (Sepolia, 2026-11-26: an estimate reverted
    // mid-sequence because the backend did not see the previous CREATE yet). That is exactly the
    // state `--resume` exists for, so only a present hash is parsed; completion still requires one.
    let registration_tx_hash = match register_manager.get("hash") {
        None | Some(serde_json::Value::Null) => None,
        Some(_) => {
            let hash =
                settlement_artifact_string(register_manager, "hash", "registerSettlementManager")?
                    .parse::<Bytes32>()
                    .map_err(|error| {
                        format!("registerSettlementManager transaction hash: {error}")
                    })?;
            if hash == Bytes32::default() {
                return Err("registerSettlementManager transaction hash is zero".to_string());
            }
            Some(hash)
        }
    };
    let registration_transaction = register_manager
        .get("transaction")
        .ok_or_else(|| "registerSettlementManager has no transaction object".to_string())?;
    let registration_input = settlement_artifact_string(
        registration_transaction,
        "input",
        "registerSettlementManager",
    )?;
    let registration_input_bytes = hex::decode(strip0x(registration_input))
        .map_err(|error| format!("decode registerSettlementManager calldata: {error}"))?;
    let registration_calldata_hash =
        Bytes32::from_bytes_be(&keccak_hash::keccak(registration_input_bytes).0)
            .map_err(|error| format!("construct registration calldata hash: {error:?}"))?;
    let registration_nonce = json_u64_quantity(
        registration_transaction
            .get("nonce")
            .ok_or_else(|| "registerSettlementManager has no nonce".to_string())?,
        "registerSettlementManager nonce",
    )?;

    Ok(SettlementBroadcastAddresses {
        backing_mle_core,
        backing_mle_adapter,
        verifier,
        manager,
        materializer,
        mle_v2_cores,
        mle_v2_adapters,
        registration_tx_hash,
        registration_calldata_hash,
        registration_nonce,
    })
}

pub(crate) fn validate_settlement_broadcast_artifact(
    contracts_dir: &Path,
    intent: &SettlementDeploymentIntent,
    reg: &serde_json::Value,
    rollup: &str,
    mle_v2_pins: &[SettlementMleV2ConfigPin; 4],
    backing_pin: &SettlementMleV2ConfigPin,
    reused: Option<&ReusedCloseFunding>,
) -> Result<SettlementBroadcastAddresses, String> {
    let expected_relative = settlement_broadcast_artifact_relative_path(intent.chain_id);
    if intent.broadcast_artifact_path != expected_relative {
        return Err(format!(
            "persisted broadcast path {:?} != deterministic path {:?}",
            intent.broadcast_artifact_path, expected_relative
        ));
    }
    let path = contracts_dir.join(&intent.broadcast_artifact_path);
    let metadata = fs::symlink_metadata(&path)
        .map_err(|e| format!("read broadcast artifact metadata {}: {e}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "broadcast artifact {} is not a regular non-symlink file",
            path.display()
        ));
    }
    if metadata.len() > SETTLEMENT_BROADCAST_ARTIFACT_MAX_BYTES {
        return Err(format!(
            "broadcast artifact {} is {} bytes, above the {} byte safety limit",
            path.display(),
            metadata.len(),
            SETTLEMENT_BROADCAST_ARTIFACT_MAX_BYTES
        ));
    }
    let bytes =
        fs::read(&path).map_err(|e| format!("read broadcast artifact {}: {e}", path.display()))?;
    let artifact: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("parse broadcast artifact {}: {e}", path.display()))?;
    validate_settlement_broadcast_value(
        &artifact,
        intent,
        reg,
        rollup,
        mle_v2_pins,
        backing_pin,
        reused,
    )
}

/// Adopt the exact final transaction from the pinned Foundry artifact only after its receipt is
/// successful, canonical and covered by the durable L1 head.  A `latest` code/readback is not
/// evidence: it can disappear in a reorg and it can be assembled from a different branch than the
/// transaction which actually registered the manager.
pub(crate) fn settlement_registration_receipt(
    rpc: &str,
    intent: &SettlementDeploymentIntent,
    rollup: &str,
    addresses: &SettlementBroadcastAddresses,
) -> Option<intmax3_zkp::partial_withdrawal_payout::L1TransactionReceipt> {
    use intmax3_zkp::partial_withdrawal_payout::L1CallKind;

    let receipt = try_read_l1_receipt(
        rpc,
        &addresses.registration_tx_hash?.to_string(),
        L1CallKind::RegisterSettlementManager,
    )?;
    let expected_from = Address::from_hex(&intent.broadcaster)
        .unwrap_or_else(|error| die(format!("parse settlement broadcaster: {error:?}")));
    let expected_to = Address::from_hex(rollup)
        .unwrap_or_else(|error| die(format!("parse settlement rollup: {error:?}")));
    if !receipt.success
        || receipt.chain_id != intent.chain_id
        || receipt.from != expected_from
        || receipt.to != expected_to
        || receipt.call_kind != L1CallKind::RegisterSettlementManager
        || receipt.calldata_hash != addresses.registration_calldata_hash
        || receipt.transaction_nonce != addresses.registration_nonce
        || receipt.block_number < intent.start_block
    {
        die(format!(
            "pinned registerSettlementManager receipt does not match the PREPARED deployment: {:?}",
            receipt
        ));
    }
    require_stable_durable_l1_checkpoint(rpc, &receipt.finalized_checkpoint);
    Some(receipt)
}

/// Phase 2: after every canonical on-chain readback passes, fill the deployed addresses and mark
/// ACTIVE.  This is fsynced before `settlement.json` is published.
pub(crate) fn activate_settlement_binding(
    state: &mut CliState,
    reg: &serde_json::Value,
    rollup: &str,
    verifier: &str,
    manager: &str,
    materializer: &str,
    activation_checkpoint: Option<intmax3_zkp::l1_finality::L1FinalizedCheckpoint>,
    runtime_code_hashes: Option<SettlementRuntimeCodeHashes>,
) {
    let (participant_root, participant_count) = staged_settlement_identity(reg);
    let binding = state
        .settlement_binding
        .as_mut()
        .unwrap_or_else(|| die("settlement activation without a fsynced PREPARED binding"));
    if binding.status != SettlementBindingStatus::Prepared
        || binding.snapshot_state_digest != state.snapshot.state.digest
        || binding.participant_root != participant_root
        || binding.participant_count != participant_count
        || !strip0x(&binding.rollup).eq_ignore_ascii_case(&strip0x(rollup))
    {
        die("settlement activation does not match the fsynced PREPARED identity");
    }
    if binding.deployment.is_some()
        && (activation_checkpoint.is_none() || runtime_code_hashes.is_none())
    {
        die(
            "production settlement activation requires a canonical finalized checkpoint and \
             runtime code hashes",
        );
    }
    if binding.deployment.is_none()
        && (activation_checkpoint.is_some() || runtime_code_hashes.is_some())
    {
        die(
            "devnet settlement activation must not claim production finality or runtime-code authority",
        );
    }
    if let Some(checkpoint) = activation_checkpoint {
        checkpoint.validate().unwrap_or_else(|error| {
            die(format!("invalid settlement activation checkpoint: {error}"))
        });
        let deployment = binding
            .deployment
            .as_ref()
            .unwrap_or_else(|| die("activation checkpoint without deployment intent"));
        if checkpoint.chain_id != deployment.chain_id
            || checkpoint.block_number < deployment.start_block
        {
            die("settlement activation checkpoint does not cover the PREPARED deployment window");
        }
        binding.activation_checkpoint = Some(checkpoint);
    }
    binding.runtime_code_hashes = runtime_code_hashes;
    binding.status = SettlementBindingStatus::Active;
    binding.verifier = Some(verifier.to_string());
    binding.manager = Some(manager.to_string());
    binding.materializer = Some(materializer.to_string());
    save_state(state);
}

/// The anvil wallet-demo path: four real circuit-specific pinned-v2 adapters plus
/// ChannelSettlementVerifier/Manager attached to the EXISTING rollup in
/// `channel_backing.json`, with the LIVE participant set from the signed snapshot.
///
/// SECURITY: `chain_id` is taken as an argument and re-checked below rather than assumed, so the
/// local-only deployment policy cannot be used off-devnet if a future refactor mis-wires the
/// dispatcher. This is an operational release-manifest boundary; proof verification is real.
pub(crate) fn deploy_settlement_devnet(rpc: &str, chain_id: u64) {
    let mut state = load_state();
    let (_, _, backing) = load_backing();
    let rollup = &backing.rollup;
    if rollup.is_empty() {
        die("no rollup address in channel_backing.json — run setup-backing first");
    }
    // hunt-2 T1-7: never deploy settlement for deployment-bound keys on another deployment.
    require_key_derivation_for_deployment(chain_id, rollup, channel_id_env(), "deploy-settlement");

    let reg = build_live_settlement_reg_record(&state);
    prepare_settlement_binding(&mut state, &reg, rollup);
    // The pattern the five exit commands now share (F4): resolve from the executable, validate,
    // announce. Kept identical here so there is ONE implementation rather than three copies.
    let plan = SettlementDeployPlan::DevnetV2;
    let contracts_dir = require_contracts_dir("deploy-settlement", &[plan.script()]);
    let contracts_dir = contracts_dir.to_string_lossy().to_string();
    let data_path = format!("{contracts_dir}/test/data/pw_reg.json");
    fs::write(
        &data_path,
        serde_json::to_string_pretty(&reg).unwrap_or_else(|e| die(e)),
    )
    .unwrap_or_else(|e| die(format!("write {data_path}: {e}")));
    eprintln!("deploy-settlement: wrote {data_path}");

    // Defence in depth: the plan was chosen from the RPC chain id and the Solidity script repeats
    // the same local-only guard. The script deploys real pinned-v2 verifiers, but its demo policy
    // must still never be mistaken for the reviewed production manifest.
    if chain_id != DEVNET_CHAIN_ID {
        die(format!(
            "refusing to deploy the wallet-demo settlement manifest on chain id {chain_id}: \
             {} is local-devnet only. This is the in-process backstop; reaching it means the \
             plan selection was bypassed.",
            SettlementDeployPlan::DevnetV2.script()
        ));
    }
    let l1_signer = L1Signer::for_chain_id(chain_id);
    let mut forge = Command::new("forge");
    forge.current_dir(&contracts_dir).args([
        "script",
        plan.script(),
        "--tc",
        plan.contract(),
        "--rpc-url",
        rpc,
        "--broadcast",
        // Concurrent tx submission hangs forge's broadcaster indefinitely against a local anvil
        // in this environment (observed: it stalls forever right after the local simulation,
        // before sending anything, regardless of anvil's mining mode). One-at-a-time avoids it.
        "--slow",
        "--code-size-limit",
        "50000",
    ]);
    l1_signer.append_to_command(&mut forge);
    let forge_out = forge
        .env("ROLLUP", rollup)
        .output()
        .unwrap_or_else(|e| die(format!("forge script failed to start: {e}")));
    let out = String::from_utf8_lossy(&forge_out.stdout);
    let err = String::from_utf8_lossy(&forge_out.stderr);
    if !forge_out.status.success() {
        die(format!(
            "forge deploy-settlement FAILED:\nstdout: {out}\nstderr: {err}"
        ));
    }

    let manager = out
        .lines()
        .chain(err.lines())
        .find_map(|l| {
            l.contains("MANAGER:")
                .then(|| l.split("MANAGER:").nth(1).unwrap_or("").trim().to_string())
        })
        .unwrap_or_else(|| {
            die(format!(
                "could not parse MANAGER from forge output:\n{out}\n{err}"
            ))
        });
    let verifier = out
        .lines()
        .chain(err.lines())
        .find_map(|l| {
            l.contains("VERIFIER:")
                .then(|| l.split("VERIFIER:").nth(1).unwrap_or("").trim().to_string())
        })
        .unwrap_or_else(|| {
            die(format!(
                "could not parse VERIFIER from forge output:\n{out}\n{err}"
            ))
        });
    let materializer = out
        .lines()
        .chain(err.lines())
        .find_map(|line| {
            line.contains("CLOSE_FUNDING_MATERIALIZER:").then(|| {
                line.split("CLOSE_FUNDING_MATERIALIZER:")
                    .nth(1)
                    .unwrap_or("")
                    .trim()
                    .to_string()
            })
        })
        .unwrap_or_else(|| {
            die(format!(
                "could not parse CLOSE_FUNDING_MATERIALIZER from forge output:\n{out}\n{err}"
            ))
        });

    activate_settlement_binding(
        &mut state,
        &reg,
        rollup,
        &verifier,
        &manager,
        &materializer,
        None,
        None,
    );
    write_json(
        "settlement.json",
        &serde_json::json!({
            "manager": manager,
            "verifier": verifier,
            "rollup": rollup,
            "close_funding_materializer": materializer,
        }),
    );
    println!(
        "deploy-settlement OK: manager={manager}, verifier={verifier}, \
         materializer={materializer}, rollup={rollup}"
    );
}

/// Proof-free configuration fixtures read by the production existing-rollup attach, besides the
/// `cli_reg_record.json` this command stages itself. They are the wire-v3 deployment configs of
/// the validity, withdrawal, close, withdrawal-claim, post-close-claim and cancel-close circuits —
/// channel- and member-independent, which is why a checked-in copy is the right source.
/// `close_lifecycle.json` is deliberately absent: it is witness/proof-derived and is only an input
/// to DeployCloseCli's explicit fresh bootstrap. The Balance-VD-dependent CloseAssetBacking config
/// is intentionally absent too: it is staged from the independently checked
/// `INTMAX_PUBLIC_CLOSE_BUNDLE` (`close_asset_backing_mle_config.json`) and plan-digested
/// separately.
///
/// Checked up front so a missing one is an actionable error here, not a `vm.readFile` revert
/// buried in forge output after the operator has already paid for a broadcast.
pub(crate) const CLOSE_CLI_FIXTURES: [&str; 6] = [
    "close_lifecycle_validity_mle_config.json",
    "close_withdrawal_mle_config.json",
    "close_intent_mle_config.json",
    "withdrawal_claim_mle_config.json",
    "post_close_claim_mle_config.json",
    "cancel_close_mle_config.json",
];

/// Ordered exactly like ChannelSettlementVerifier's immutable constructor slots.
pub(crate) const SETTLEMENT_MLE_V2_CONFIGS: [(&str, &str); 4] = [
    ("close", "close_intent_mle_config.json"),
    ("withdrawal claim", "withdrawal_claim_mle_config.json"),
    ("post-close claim", "post_close_claim_mle_config.json"),
    ("cancel close", "cancel_close_mle_config.json"),
];

pub(crate) const ROLLUP_MLE_V2_CONFIGS: [(&str, &str, &str); 2] = [
    (
        "validity",
        "validityMleVerifier()(address)",
        "close_lifecycle_validity_mle_config.json",
    ),
    (
        "withdrawal",
        "withdrawalMleVerifier()(address)",
        "close_withdrawal_mle_config.json",
    ),
];

pub(crate) const ROLLUP_VALIDITY_CONFIG_ENV: &str = "WALLET_VALIDITY_CONFIG";
pub(crate) const ROLLUP_VALIDITY_CONFIG_LABEL: &str =
    "WALLET_VALIDITY_CONFIG (the producer's export)";

/// The validity circuit configuration the attached rollup must pin. Off the local devnet it is the
/// PUBLISHING producer's own export (`export-wallet-validity-config`), the file `Deploy.s.sol`
/// pinned the rollup to — never the test fixture. A rollup pinned to anything else finalizes no
/// producer block and, with no refund path, locks every deposit for good: the first Sepolia rollup
/// was pinned to the arity-[2] fixture under a 2,4,8,16 producer. On the devnet the checked-in
/// fixture stays the default.
pub(crate) fn rollup_validity_config_path(chain_id: u64) -> Result<Option<PathBuf>, String> {
    match std::env::var(ROLLUP_VALIDITY_CONFIG_ENV) {
        Ok(value) if !value.trim().is_empty() => Ok(Some(PathBuf::from(value.trim()))),
        _ if chain_id == DEVNET_CHAIN_ID => Ok(None),
        _ => Err(format!(
            "{ROLLUP_VALIDITY_CONFIG_ENV} (the producer's exported validity config) is required off \
             the local devnet: the attached rollup's validity verifier must pin the producer's own \
             circuit configuration, never the test fixture"
        )),
    }
}

/// `cast call <to> <sig> [args…]`, trimmed. Every read-back below goes through this.
pub(crate) fn cast_call(rpc: &str, to: &str, sig: &str, args: &[&str]) -> String {
    let mut argv: Vec<&str> = vec!["call", to, sig];
    argv.extend_from_slice(args);
    argv.extend_from_slice(&["--rpc-url", rpc]);
    strip_cast_number_annotations(&cast(&argv))
}

pub(crate) fn cast_call_at(
    rpc: &str,
    to: &str,
    sig: &str,
    args: &[&str],
    block_number: u64,
) -> String {
    let block = format!("0x{block_number:x}");
    let mut argv: Vec<&str> = vec!["call", to, sig];
    argv.extend_from_slice(args);
    argv.extend_from_slice(&["--block", &block, "--rpc-url", rpc]);
    strip_cast_number_annotations(&cast(&argv))
}

/// `cast call` decodes an integer at or above 10 000 as `<decimal> [<scientific>]`, e.g.
/// `11155111 [1.115e7]`. The bracket is display-only; every caller compares or parses the exact
/// decimal, so drop it per output line (tuple returns print one value per line). Only a line
/// that is exactly `<digits> [<annotation>]` is rewritten: addresses, hashes, bools and byte
/// strings never have that shape and pass through unchanged.
pub(crate) fn strip_cast_number_annotations(output: &str) -> String {
    output
        .trim()
        .lines()
        .map(|line| {
            let line = line.trim();
            match line.split_once(' ') {
                Some((digits, annotation))
                    if !digits.is_empty()
                        && digits.bytes().all(|b| b.is_ascii_digit())
                        && annotation.starts_with('[')
                        && annotation.ends_with(']') =>
                {
                    digits
                }
                _ => line,
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn cast_code_at(rpc: &str, address: &str, block_number: u64) -> String {
    let block = format!("0x{block_number:x}");
    cast(&["code", address, "--block", &block, "--rpc-url", rpc])
        .trim()
        .to_string()
}

pub(crate) fn settlement_runtime_code_hash_at(
    rpc: &str,
    address: &str,
    block_number: u64,
) -> Bytes32 {
    let encoded = cast_code_at(rpc, address, block_number);
    let body = encoded
        .strip_prefix("0x")
        .or_else(|| encoded.strip_prefix("0X"))
        .unwrap_or_else(|| die(format!("runtime code for {address} is not 0x-prefixed hex")));
    if body.is_empty() || body.len() % 2 != 0 {
        die(format!(
            "runtime code for {address} is empty or malformed at block {block_number}"
        ));
    }
    let bytes = hex::decode(body)
        .unwrap_or_else(|error| die(format!("decode runtime code for {address}: {error}")));
    if bytes.is_empty() {
        die(format!(
            "runtime code for {address} is empty at block {block_number}"
        ));
    }
    Bytes32::from_bytes_be(&keccak_hash::keccak(bytes).0)
        .unwrap_or_else(|error| die(format!("construct runtime code hash: {error:?}")))
}

pub(crate) fn require_settlement_runtime_code_hashes_at(
    rpc: &str,
    rollup: &str,
    verifier: &str,
    manager: &str,
    materializer: &str,
    expected: &SettlementRuntimeCodeHashes,
    block_number: u64,
) {
    for (label, address, expected_hash) in [
        ("rollup", rollup, expected.rollup),
        ("settlement verifier", verifier, expected.verifier),
        ("settlement manager", manager, expected.manager),
        (
            "close-funding materializer",
            materializer,
            expected.materializer,
        ),
    ] {
        let observed = settlement_runtime_code_hash_at(rpc, address, block_number);
        if observed != expected_hash {
            die(format!(
                "{label} runtime code hash changed at durable block {block_number}: expected \
                 {expected_hash}, observed {observed}; refusing fund-moving operation"
            ));
        }
    }
}

pub(crate) fn cast_call_maybe_at(
    rpc: &str,
    to: &str,
    signature: &str,
    block_number: Option<u64>,
) -> String {
    match block_number {
        Some(block) => cast_call_at(rpc, to, signature, &[], block),
        None => cast_call(rpc, to, signature, &[]),
    }
}

pub(crate) fn cast_code_maybe_at(rpc: &str, address: &str, block_number: Option<u64>) -> String {
    match block_number {
        Some(block) => cast_code_at(rpc, address, block),
        None => cast(&["code", address, "--rpc-url", rpc])
            .trim()
            .to_string(),
    }
}

pub(crate) fn require_mle_v2_pair_pin(
    rpc: &str,
    chain_id: u64,
    adapter: &str,
    expected_core: Option<&str>,
    pin: &SettlementMleV2ConfigPin,
    block_number: Option<u64>,
) -> String {
    let adapter_address = Address::from_hex(adapter)
        .unwrap_or_else(|error| die(format!("{} adapter address: {error:?}", pin.label)));
    if adapter_address == Address::default()
        || strip0x(&cast_code_maybe_at(rpc, adapter, block_number)).is_empty()
    {
        die(format!(
            "post-deploy check FAILED: {} pinned-v2 adapter {adapter} has no code",
            pin.label
        ));
    }
    let core = cast_call_maybe_at(rpc, adapter, "core()(address)", block_number);
    let core_address = Address::from_hex(&core)
        .unwrap_or_else(|error| die(format!("{} core address: {error:?}", pin.label)));
    if core_address == Address::default()
        || strip0x(&cast_code_maybe_at(rpc, &core, block_number)).is_empty()
        || expected_core
            .is_some_and(|expected| !strip0x(expected).eq_ignore_ascii_case(&strip0x(&core)))
    {
        die(format!(
            "post-deploy check FAILED: {} adapter {adapter} exposes unexpected/unavailable core \
             {core}",
            pin.label
        ));
    }

    for (contract, address) in [("adapter", adapter), ("core", core.as_str())] {
        let allowed = cast_call_maybe_at(rpc, address, "allowedChainId()(uint256)", block_number);
        let allowed = json_u64_quantity(
            &serde_json::Value::String(allowed),
            &format!("{} {contract} allowedChainId", pin.label),
        )
        .unwrap_or_else(|error| die(error));
        if allowed != chain_id {
            die(format!(
                "post-deploy check FAILED: {} {contract} {address} allows chain {allowed}, \
                 expected {chain_id}",
                pin.label
            ));
        }
    }

    for (signature, expected, field) in [
        (
            "preprocessedCommitmentRoot()(bytes32)",
            pin.preprocessed_root.to_hex(),
            "preprocessed commitment root",
        ),
        (
            "circuitConfigDigest()(bytes32)",
            pin.circuit_config_digest.to_hex(),
            "circuit-config digest",
        ),
        (
            "whirParametersDigest()(bytes32)",
            pin.whir_parameters_digest.to_hex(),
            "WHIR-parameters digest",
        ),
        (
            "verificationConfigDigest()(bytes32)",
            pin.verification_config_digest.to_hex(),
            "verification-config digest",
        ),
        (
            "whirProtocolIdFirst()(bytes32)",
            format!("0x{}", hex::encode(&pin.whir_protocol_id[..32])),
            "WHIR protocol-id first word",
        ),
        (
            "whirProtocolIdSecond()(bytes32)",
            format!("0x{}", hex::encode(&pin.whir_protocol_id[32..])),
            "WHIR protocol-id second word",
        ),
        (
            "whirSessionId()(bytes32)",
            pin.whir_session_id.to_hex(),
            "WHIR session id",
        ),
    ] {
        let observed = cast_call_maybe_at(rpc, &core, signature, block_number);
        if !observed.eq_ignore_ascii_case(&expected) {
            die(format!(
                "post-deploy check FAILED: {} core {field} {observed} != config fixture {} \
                 value {expected}",
                pin.label, pin.file
            ));
        }
    }
    for (limb, expected) in pin.circuit_digest.iter().enumerate() {
        let signature = format!("circuitDigest{limb}()(uint64)");
        let observed = cast_call_maybe_at(rpc, &core, &signature, block_number);
        let observed = json_u64_quantity(
            &serde_json::Value::String(observed),
            &format!("{} circuit digest limb {limb}", pin.label),
        )
        .unwrap_or_else(|error| die(error));
        if observed != *expected {
            die(format!(
                "post-deploy check FAILED: {} circuit digest limb {limb} {observed} != config \
                 fixture {} value {expected}",
                pin.label, pin.file
            ));
        }
    }
    core
}

pub(crate) fn require_rollup_mle_v2_bindings(
    rpc: &str,
    chain_id: u64,
    rollup: &str,
    pins: &[SettlementMleV2ConfigPin; 2],
    block_number: Option<u64>,
) {
    let mut adapters = HashSet::new();
    for (index, (_, getter, _)) in ROLLUP_MLE_V2_CONFIGS.iter().enumerate() {
        let adapter = match block_number {
            Some(block) => cast_call_at(rpc, rollup, getter, &[], block),
            None => cast_call(rpc, rollup, getter, &[]),
        };
        if !adapters.insert(strip0x(&adapter).to_ascii_lowercase()) {
            die("post-deploy check FAILED: rollup reuses one adapter for validity and withdrawal");
        }
        require_mle_v2_pair_pin(rpc, chain_id, &adapter, None, &pins[index], block_number);
    }
}

pub(crate) fn require_settlement_mle_v2_bindings_at(
    rpc: &str,
    chain_id: u64,
    settlement_verifier: &str,
    cores: &[String; 4],
    adapters: &[String; 4],
    pins: &[SettlementMleV2ConfigPin; 4],
    checkpoint: &intmax3_zkp::l1_finality::L1FinalizedCheckpoint,
) {
    let adapter_getters = [
        "closeMleVerifier()(address)",
        "withdrawalClaimMleVerifier()(address)",
        "postCloseClaimMleVerifier()(address)",
        "cancelCloseMleVerifier()(address)",
    ];
    for index in 0..4 {
        let pin = &pins[index];
        let adapter = &adapters[index];
        let core = &cores[index];
        let block = checkpoint.block_number;

        let parent_binding =
            cast_call_at(rpc, settlement_verifier, adapter_getters[index], &[], block);
        if !strip0x(&parent_binding).eq_ignore_ascii_case(&strip0x(adapter)) {
            die(format!(
                "post-deploy check FAILED: {} parent adapter is {parent_binding}, expected \
                 {adapter} from the pinned broadcast artifact",
                pin.label
            ));
        }
        require_mle_v2_pair_pin(rpc, chain_id, adapter, Some(core), pin, Some(block));
    }
}

/// Deploy a REAL settlement stack (real MLE/WHIR verifier data for all four settlement statements)
/// via `DeployCloseCli.s.sol`, after checking every precondition a real deployment needs.
///
/// This is stage two of production deployment: the already-live rollup continues to own validity,
/// KZG, withdrawal verification and the channel's escrow; this command attaches the four real
/// settlement VKs, the cosigner-only registration and one manager whose immutable participant
/// root is derived from the current N-of-N-signed snapshot.
pub(crate) fn deploy_settlement_real(rpc: &str, chain_id: u64) {
    let plan = SettlementDeployPlan::RealChain;
    let channel_id = channel_id_env();

    // ── Preconditions. ALL of them run before anything is written or broadcast, so a real-chain
    //    deploy fails on a message an operator can act on rather than on raw forge output. ──

    if std::path::Path::new("settlement.json").exists() {
        die(
            "settlement.json already exists in this working directory — refusing to deploy a \
             SECOND settlement stack. The durable cli_state.json settlement binding is the \
             authoritative freeze; deleting this address file does not permit a redeploy or join.",
        );
    }

    let contracts_dir = require_contracts_dir("deploy-settlement", &[plan.script()]);
    let missing: Vec<&str> = CLOSE_CLI_FIXTURES
        .iter()
        .copied()
        .filter(|f| !contracts_dir.join("test").join("data").join(f).is_file())
        .collect();
    if !missing.is_empty() {
        die(format!(
            "`deploy-settlement` (real chain): {} is missing the verifier-data fixtures \
             {} reads: {}.\n\
             These carry the circuits' MLE/WHIR verifier data; without them the settlement VKs \
             cannot be keyed and the channel could be closed by nobody.",
            contracts_dir.join("test/data").display(),
            plan.script(),
            missing.join(", ")
        ));
    }

    let settlement_mle_v2_pins = load_settlement_mle_v2_config_pins(&contracts_dir)
        .unwrap_or_else(|error| die(format!("preflight settlement MLE v2 configs: {error}")));
    let rollup_validity_config =
        rollup_validity_config_path(chain_id).unwrap_or_else(|error| die(error));
    let rollup_mle_v2_pins =
        load_rollup_mle_v2_config_pins(&contracts_dir, rollup_validity_config.as_deref())
            .unwrap_or_else(|error| die(format!("load existing-rollup MLE v2 configs: {error}")));
    let l1_signer = L1Signer::for_chain_id(chain_id);

    // SECURITY: the member set this deploy REGISTERS on L1 is derived from the co-signer key
    // provenance. Under `INTMAX_INSECURE_DETERMINISTIC_KEYS` every one of those members' SECRET
    // keys is computable by anyone who can read this public repository — i.e. anyone could produce
    // the N-of-N signatures a close needs and take the channel's funds. That is fund-fatal on a
    // real chain and merely convenient on anvil, so it is refused HERE rather than at genesis.
    if matches!(key_provenance(), KeyProvenance::InsecureDeterministic) {
        die(format!(
            "{INSECURE_KEYS_ENV} is set and chain id {chain_id} is not the local devnet — refusing \
             to register a channel whose co-signer SECRET keys are publicly derivable.\n\
             Provision {COSIGNER_KEYFILE_ENV} (a 0600 file outside the repo) and re-run; see \
             doc/docs/deploy-runbook.md."
        ));
    }

    let mut state = load_state();
    if let Some(binding) = &state.settlement_binding {
        if binding.status == SettlementBindingStatus::Active {
            die(format!(
                "settlement is already durably ACTIVE at manager {:?} on rollup {}; deleting \
                 settlement.json cannot reopen deployment or delegate joins",
                binding.manager, binding.rollup
            ));
        }
    }
    let (_, _, backing) = load_backing();
    let backing_rollup = Address::from_hex(backing.rollup.trim()).unwrap_or_else(|_| {
        die(format!(
            "{BACKING_FILE} rollup is not a 20-byte address: {:?}",
            backing.rollup
        ))
    });
    if backing_rollup == Address::default() {
        die(format!("{BACKING_FILE} has a zero rollup address"));
    }
    let backing_rollup_hex = backing_rollup.to_hex();
    // hunt-2 T1-7: never deploy settlement for deployment-bound keys on another deployment.
    require_key_derivation_for_deployment(
        chain_id,
        &backing_rollup_hex,
        channel_id_env(),
        "deploy-settlement",
    );
    let broadcaster = l1_signer.address();

    // ── Stage every runtime input the script takes that is not checked in. ──
    //
    // LIVENESS: `DeployCloseCli.s.sol` reads `test/data/cli_reg_record.json`. Only the Rust E2Es
    // ever staged it (they copy it after `export-reg-record` runs in the repo root); no product
    // driver did, so the real script was unreachable from the CLI at all. The registration record
    // keeps one derivation from the verified live snapshot; the distinct backing bundle is checked
    // and staged below before the PREPARED deployment identity is fsynced.
    let reg = build_live_settlement_reg_record(&state);
    let broadcaster_is_active = reg["recipients"].as_array().is_some_and(|recipients| {
        recipients.iter().any(|r| {
            r.as_str()
                .is_some_and(|s| strip0x(s).eq_ignore_ascii_case(&strip0x(&broadcaster)))
        })
    });
    if !broadcaster_is_active {
        die(format!(
            "settlement broadcaster {broadcaster} is not an active recipient in the N-of-N-signed \
             live BalanceState. Align INTMAX_L1_ACCOUNT with a signed-state recipient before deploy."
        ));
    }
    let rollup_deployer = cast_call(rpc, &backing_rollup_hex, "deployer()(address)", &[]);
    if !rollup_deployer.eq_ignore_ascii_case(&broadcaster) {
        die(format!(
            "settlement broadcaster {broadcaster} is not the deployer of backing rollup \
             {backing_rollup_hex} (on-chain deployer {rollup_deployer}); registerChannel and \
             registerSettlementManager would revert"
        ));
    }
    require_rollup_mle_v2_bindings(
        rpc,
        chain_id,
        &backing_rollup_hex,
        &rollup_mle_v2_pins,
        None,
    );
    let kzg = cast_call(rpc, &backing_rollup_hex, "kzgVerifier()(address)", &[]);
    if strip0x(&kzg).trim_matches('0').is_empty() {
        die(format!(
            "backing rollup {backing_rollup_hex} has no KZG verifier"
        ));
    }
    let resume_prepared = state
        .settlement_binding
        .as_ref()
        .is_some_and(|binding| binding.status == SettlementBindingStatus::Prepared);
    stage_close_backing_bundle(
        &contracts_dir,
        resume_prepared,
        chain_id,
        &backing_rollup_hex,
        channel_id,
    );
    // The staged config is the exact constructor input of the materializer's backing adapter;
    // pin it like the four checked-in settlement configs so the broadcast can be validated.
    let backing_mle_v2_pin = load_mle_v2_config_pin(
        &contracts_dir,
        "close asset backing",
        STAGED_CLOSE_BACKING_MLE_CONFIG,
    )
    .unwrap_or_else(|error| die(format!("staged CloseAssetBacking MLE v2 config: {error}")));
    let late_adapter = canonical_hex(
        &std::env::var("LATE_INCOMING_VERIFIER")
            .unwrap_or_else(|_| die("LATE_INCOMING_VERIFIER is required")),
        20,
        "late incoming verifier",
    )
    .unwrap_or_else(|e| die(e));
    let late_config_path = std::env::var("LATE_MLE_CONFIG_PATH")
        .unwrap_or_else(|_| die("LATE_MLE_CONFIG_PATH is required (use an absolute path)"));
    // load_mle_v2_config_pin resolves under test/data; canonicalize the explicit path first.
    let late_config_path = fs::canonicalize(contracts_dir.join(late_config_path))
        .unwrap_or_else(|e| die(format!("late incoming config: {e}")));
    let late_config_text = fs::read_to_string(&late_config_path).unwrap_or_else(|e| die(e));
    MleVerifierV2ConfigFixture::from_canonical_json(&late_config_text).unwrap_or_else(|e| die(e));
    let late_config_value = serde_json::from_str(&late_config_text).unwrap_or_else(|e| die(e));
    let late_pin = parse_settlement_mle_v2_config_pin(
        &late_config_value,
        "late incoming",
        "LATE_MLE_CONFIG_PATH",
    )
    .unwrap_or_else(|e| die(e));
    require_mle_v2_pair_pin(rpc, chain_id, &late_adapter, None, &late_pin, None);
    let late_deposit_adapter = canonical_hex(
        &std::env::var("LATE_DEPOSIT_VERIFIER")
            .unwrap_or_else(|_| die("LATE_DEPOSIT_VERIFIER is required")),
        20,
        "late deposit verifier",
    )
    .unwrap_or_else(|e| die(e));
    let late_deposit_config_path = std::env::var("LATE_DEPOSIT_MLE_CONFIG_PATH")
        .unwrap_or_else(|_| die("LATE_DEPOSIT_MLE_CONFIG_PATH is required (use an absolute path)"));
    let late_deposit_config_path = fs::canonicalize(contracts_dir.join(late_deposit_config_path))
        .unwrap_or_else(|e| die(format!("late deposit config: {e}")));
    let late_deposit_config_text =
        fs::read_to_string(&late_deposit_config_path).unwrap_or_else(|e| die(e));
    MleVerifierV2ConfigFixture::from_canonical_json(&late_deposit_config_text)
        .unwrap_or_else(|e| die(e));
    let late_deposit_config_value =
        serde_json::from_str(&late_deposit_config_text).unwrap_or_else(|e| die(e));
    let late_deposit_pin = parse_settlement_mle_v2_config_pin(
        &late_deposit_config_value,
        "late deposit",
        "LATE_DEPOSIT_MLE_CONFIG_PATH",
    )
    .unwrap_or_else(|e| die(e));
    require_mle_v2_pair_pin(
        rpc,
        chain_id,
        &late_deposit_adapter,
        None,
        &late_deposit_pin,
        None,
    );
    let existing_settlement_manager = existing_settlement_manager_env().unwrap_or_else(|e| die(e));
    let reused = reused_close_funding(
        rpc,
        chain_id,
        &backing_rollup_hex,
        &existing_settlement_manager,
        &late_adapter,
        &late_deposit_adapter,
        &backing_mle_v2_pin,
    );
    if let Some(reused) = &reused {
        eprintln!(
            "[deploy-settlement] reusing the rollup's close-funding materializer {} (backing \
             adapter {}) from {existing_settlement_manager}",
            reused.materializer, reused.backing_mle_adapter
        );
    }
    let data_dir = contracts_dir.join("test").join("data");
    let reg_path = data_dir.join("cli_reg_record.json");
    fs::write(
        &reg_path,
        serde_json::to_string_pretty(&reg).unwrap_or_else(|e| die(e)),
    )
    .unwrap_or_else(|e| die(format!("write {}: {e}", reg_path.display())));
    eprintln!(
        "[deploy-settlement] staged {} (channel {channel_id}, {} cosigners + {} delegates, existing rollup {})",
        reg_path.display(),
        reg["member_count"],
        reg["active_delegate_count"],
        backing_rollup_hex
    );

    // The PREPARED write below pauses delegate joins until this deployment is ACTIVE.  It includes
    // the exact chain/signer/start nonce and local-input digest, and is fsynced before Forge
    // can send transaction zero.  An existing PREPARED binding selects --resume, or a fresh run
    // at the SAME pinned start nonce only while the broadcaster has sent nothing since
    // (`prepared_retry_mode`); it never starts a run with shifted nonces and orphan CREATE
    // addresses.
    let deploy_mode = prepare_real_settlement_binding(
        rpc,
        &contracts_dir,
        &mut state,
        &reg,
        &backing_rollup_hex,
        chain_id,
        &broadcaster,
    );
    let deployment_intent = state
        .settlement_binding
        .as_ref()
        .and_then(|binding| binding.deployment.clone())
        .unwrap_or_else(|| die("PREPARED production settlement lost its deployment identity"));

    let before_resume = if deploy_mode == RealSettlementDeployMode::Resume {
        Some(
            validate_settlement_broadcast_artifact(
                &contracts_dir,
                &deployment_intent,
                &reg,
                &backing_rollup_hex,
                &settlement_mle_v2_pins,
                &backing_mle_v2_pin,
                reused.as_ref(),
            )
            .unwrap_or_else(|e| {
                die(format!(
                    "refusing `forge --resume`: the pinned broadcast artifact failed validation: \
                     {e}. No fresh deployment will be attempted."
                ))
            }),
        )
    } else {
        None
    };
    let already_complete = before_resume.as_ref().is_some_and(|addresses| {
        settlement_registration_receipt(rpc, &deployment_intent, &backing_rollup_hex, addresses)
            .is_some()
    });

    if already_complete {
        eprintln!(
            "[deploy-settlement] the pinned final registerSettlementManager transaction is already \
             canonical and finalized; skipping --resume and proceeding to checkpoint-pinned readback"
        );
    } else {
        let mut forge = Command::new("forge");
        forge.current_dir(&contracts_dir).args([
            "script",
            plan.script(),
            "--tc",
            plan.contract(),
            "--rpc-url",
            rpc,
            "--broadcast",
            // Sequential broadcast: the deploy's transactions are dependent (VK latches and
            // registrations target contracts created earlier in the same run), and a public
            // network can reorder or drop a parallel batch.
            "--slow",
            // Gas limits from the chain's eth_estimateGas, made after the previous transaction is
            // mined (--slow), not from forge's local simulation, which prices by foundry.toml's
            // evm_version. Sepolia's fork of 2026-10-06 charges ~1,540 gas per deployed code byte
            // and ~111k per new storage slot, so simulated limits run deploys out of gas.
            "--skip-simulation",
            // No --code-size-limit here (unlike the anvil paths): a public chain enforces EIP-170
            // and EIP-3860 itself, so a raised simulation limit only hides a deployment the chain
            // will reject. It also applies twice its value to the SCRIPT contract's initcode,
            // which forge otherwise exempts, and DeployCloseCli is far above 100 000 bytes.
        ]);
        // Fees: forge's estimator tips ~1 gwei, while Sepolia includes 2-wei tips (2026-11-03: base
        // fee 18 wei), and the repriced deploys burn hundreds of millions of gas. Tip
        // FORGE_PRIORITY_FEE_WEI (default 1 mwei) under a max fee of FORGE_MAX_FEE_WEI, by default
        // twice the current base fee plus the tip, as rebuild-public-rollup.sh does. Both are
        // explicit: forge's own max-fee estimate can fall below the tip ("max priority fee per gas
        // higher than max fee per gas"), and the node refuses a transaction whose gas limit x max
        // fee exceeds the balance, so a large fixed cap fails too.
        let fee_env = |name: &str| -> Option<u128> {
            std::env::var(name)
                .ok()
                .filter(|value| !value.is_empty())
                .map(|value| {
                    value.parse::<u128>().unwrap_or_else(|_| {
                        die(format!(
                            "{name} must be a decimal wei amount, got {value:?}"
                        ))
                    })
                })
        };
        let tip = fee_env("FORGE_PRIORITY_FEE_WEI").unwrap_or(1_000_000);
        let max_fee = fee_env("FORGE_MAX_FEE_WEI").unwrap_or_else(|| {
            let base = cast(&["base-fee", "--rpc-url", rpc]);
            let base = base
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<u128>().ok())
                .unwrap_or_else(|| die(format!("unreadable base fee {base:?}")));
            2 * base + tip
        });
        forge.args([
            "--priority-gas-price".to_string(),
            tip.to_string(),
            "--with-gas-price".to_string(),
            max_fee.to_string(),
        ]);
        if deploy_mode == RealSettlementDeployMode::Resume {
            forge.arg("--resume");
            eprintln!(
                "[deploy-settlement] resuming the validated pinned Foundry run at start nonce {}",
                deployment_intent.start_nonce
            );
        }
        l1_signer.append_to_command(&mut forge);
        let forge_out = forge
            .env("EXISTING_ROLLUP", &backing_rollup_hex)
            .env("EXPECTED_BROADCASTER", &broadcaster)
            .env(
                EXISTING_SETTLEMENT_MANAGER_ENV,
                &deployment_intent.existing_settlement_manager,
            )
            .output()
            .unwrap_or_else(|e| die(format!("forge script failed to start: {e}")));
        if !forge_out.status.success() {
            die(format!(
                "forge deploy-settlement ({}) FAILED while cli_state remains PREPARED. A retry \
                 resumes the validated pinned artifact, or restarts at the same pinned start nonce \
                 if the broadcaster has sent nothing since; it never starts a shifted nonce \
                 sequence.\nstdout: {}\nstderr: {}",
                plan.script(),
                String::from_utf8_lossy(&forge_out.stdout),
                String::from_utf8_lossy(&forge_out.stderr)
            ));
        }
    }

    // Never trust console text for addresses, especially on --resume (which may print none). The
    // exact transaction artifact names the CREATE results and is checked against every CALL target
    // and ABI payload before any address reaches the durable ACTIVE record.
    let addresses = validate_settlement_broadcast_artifact(
        &contracts_dir,
        &deployment_intent,
        &reg,
        &backing_rollup_hex,
        &settlement_mle_v2_pins,
        &backing_mle_v2_pin,
        reused.as_ref(),
    )
    .unwrap_or_else(|e| die(format!("post-broadcast artifact validation failed: {e}")));
    if addresses.registration_tx_hash.is_none() {
        die(
            "post-broadcast artifact validation failed: Foundry reported success but the final \
             registerSettlementManager entry has no transaction hash; cli_state remains PREPARED",
        );
    }
    let rollup = backing_rollup_hex;
    let registration_receipt = settlement_registration_receipt(
        rpc,
        &deployment_intent,
        &rollup,
        &addresses,
    )
    .unwrap_or_else(|| {
        die(
            "the pinned registerSettlementManager transaction has no canonical finalized receipt; \
             cli_state remains PREPARED and a retry will reconcile the same artifact",
        )
    });
    let activation_checkpoint = registration_receipt.finalized_checkpoint;
    let backing_mle_core = addresses.backing_mle_core;
    let backing_mle_adapter = addresses.backing_mle_adapter;
    let verifier = addresses.verifier;
    let manager = addresses.manager;
    let materializer = addresses.materializer;
    let mle_v2_cores = addresses.mle_v2_cores;
    let mle_v2_adapters = addresses.mle_v2_adapters;
    let mle_v2_pins = settlement_mle_v2_pins;

    // ── Read the whole exit checklist back FROM THE CHAIN. ──
    //
    // SECURITY / LIVENESS: not a duplicate of the script's own `require`s. This is the CLI
    // asserting, against the deployed bytecode, that every latch an honest exit depends on is set
    // BEFORE it records an address an operator will fund. Each item below was, at some point in
    // this repository's history, exactly the thing that was missing on a real deployment while the
    // deploy "succeeded": the withdrawal VK (money in, no money out), `registerSettlementManager`
    // (pw-finalize reverts after the user waited out the challenge period), and the
    // cancel-close / post-close-claim VKs (audit622 A-M4).
    for address in [
        &verifier,
        &manager,
        &materializer,
        &backing_mle_core,
        &backing_mle_adapter,
    ]
    .into_iter()
    .chain(mle_v2_cores.iter())
    .chain(mle_v2_adapters.iter())
    {
        if strip0x(&cast_code_at(
            rpc,
            address,
            activation_checkpoint.block_number,
        ))
        .is_empty()
        {
            die(format!(
                "post-deploy check FAILED: {address} has no code at finalized activation block {}",
                activation_checkpoint.block_number
            ));
        }
    }
    let runtime_code_hashes = SettlementRuntimeCodeHashes {
        rollup: settlement_runtime_code_hash_at(rpc, &rollup, activation_checkpoint.block_number),
        verifier: settlement_runtime_code_hash_at(
            rpc,
            &verifier,
            activation_checkpoint.block_number,
        ),
        manager: settlement_runtime_code_hash_at(rpc, &manager, activation_checkpoint.block_number),
        materializer: settlement_runtime_code_hash_at(
            rpc,
            &materializer,
            activation_checkpoint.block_number,
        ),
    };
    require_rollup_mle_v2_bindings(
        rpc,
        chain_id,
        &rollup,
        &rollup_mle_v2_pins,
        Some(activation_checkpoint.block_number),
    );
    require_settlement_mle_v2_bindings_at(
        rpc,
        chain_id,
        &verifier,
        &mle_v2_cores,
        &mle_v2_adapters,
        &mle_v2_pins,
        &activation_checkpoint,
    );
    // Without the distinct CloseAssetBacking adapter, an N-of-N signed head can close but its
    // exact whole-token vector can never be attested or materialized into Rollup withdrawals.
    let backing_mle_verifier = cast_call_at(
        rpc,
        &materializer,
        "backingMleVerifier()(address)",
        &[],
        activation_checkpoint.block_number,
    );
    if !strip0x(&backing_mle_verifier).eq_ignore_ascii_case(&strip0x(&backing_mle_adapter)) {
        die(format!(
            "post-deploy check FAILED: materializer {materializer} is bound to backing adapter \
             {backing_mle_verifier}, not the adapter {backing_mle_adapter} created and pinned by \
             this run"
        ));
    }
    require_mle_v2_pair_pin(
        rpc,
        chain_id,
        &backing_mle_adapter,
        Some(&backing_mle_core),
        &backing_mle_v2_pin,
        Some(activation_checkpoint.block_number),
    );
    let deployed_late = cast_call_at(
        rpc,
        &materializer,
        "lateIncomingMleVerifier()(address)",
        &[],
        activation_checkpoint.block_number,
    );
    if !strip0x(&deployed_late)
        .eq_ignore_ascii_case(&strip0x(&deployment_intent.late_incoming_verifier))
    {
        die("materializer late incoming verifier differs from prepared deployment intent");
    }
    require_mle_v2_pair_pin(
        rpc,
        chain_id,
        &deployed_late,
        None,
        &late_pin,
        Some(activation_checkpoint.block_number),
    );
    let deployed_late_deposit = cast_call_at(
        rpc,
        &materializer,
        "lateDepositMleVerifier()(address)",
        &[],
        activation_checkpoint.block_number,
    );
    if !strip0x(&deployed_late_deposit)
        .eq_ignore_ascii_case(&strip0x(&deployment_intent.late_deposit_verifier))
    {
        die("materializer late deposit verifier differs from prepared deployment intent");
    }
    require_mle_v2_pair_pin(
        rpc,
        chain_id,
        &deployed_late_deposit,
        None,
        &late_deposit_pin,
        Some(activation_checkpoint.block_number),
    );
    let registered = cast_call_at(
        rpc,
        &rollup,
        "isRegisteredSettlementManager(address)(bool)",
        &[&manager],
        activation_checkpoint.block_number,
    );
    if registered != "true" {
        die(format!(
            "post-deploy check FAILED: rollup {rollup} does not list manager {manager} as a \
             registered settlement manager (got {registered:?}).\n\
             Registration is what binds the manager to the rollup's CloseFundingMaterializer \
             journal; an unregistered manager's close backing can never be admitted."
        ));
    }
    let commitment = cast_call_at(
        rpc,
        &rollup,
        "channelMemberSetCommitment(uint32)(bytes32)",
        &[&channel_id.to_string()],
        activation_checkpoint.block_number,
    );
    if commitment
        .trim_start_matches("0x")
        .trim_matches('0')
        .is_empty()
    {
        die(format!(
            "post-deploy check FAILED: channel {channel_id} has no member-set commitment on rollup \
             {rollup} (got {commitment:?}) — registerChannel did not take effect for THIS channel \
             id, so no close proof for it could ever verify."
        ));
    }
    let bound_verifier = cast_call_at(
        rpc,
        &manager,
        "verifier()(address)",
        &[],
        activation_checkpoint.block_number,
    );
    if !bound_verifier.eq_ignore_ascii_case(&verifier) {
        die(format!(
            "post-deploy check FAILED: manager {manager} is bound to verifier {bound_verifier}, \
             not to the {verifier} this run just keyed. The VKs checked above would gate a \
             DIFFERENT contract than the one the manager consults."
        ));
    }
    let bound_materializer = cast_call_at(
        rpc,
        &manager,
        "closeFundingMaterializer()(address)",
        &[],
        activation_checkpoint.block_number,
    );
    if !bound_materializer.eq_ignore_ascii_case(&materializer) {
        die(format!(
            "post-deploy check FAILED: manager {manager} is bound to close-funding materializer \
             {bound_materializer}, not the pinned deployment {materializer}"
        ));
    }
    let materializer_rollup = cast_call_at(
        rpc,
        &materializer,
        "rollup()(address)",
        &[],
        activation_checkpoint.block_number,
    );
    if !materializer_rollup.eq_ignore_ascii_case(&rollup) {
        die(format!(
            "post-deploy check FAILED: close-funding materializer {materializer} is bound to \
             rollup {materializer_rollup}, not the channel backing rollup {rollup}"
        ));
    }
    let bound_channel = cast_call_at(
        rpc,
        &manager,
        "channelId()(bytes4)",
        &[],
        activation_checkpoint.block_number,
    );
    let expect_channel = format!("0x{channel_id:08x}");
    if !bound_channel.eq_ignore_ascii_case(&expect_channel) {
        die(format!(
            "post-deploy check FAILED: manager {manager} is bound to channel {bound_channel}, but \
             this working directory operates channel {channel_id} ({expect_channel}). \
             INTMAX_CHANNEL and the deployed manager disagree."
        ));
    }
    let expected_root = reg["participant_root"]
        .as_str()
        .unwrap_or_else(|| die("staged record missing participant_root"));
    let bound_root = cast_call_at(
        rpc,
        &manager,
        "participantRoot()(bytes32)",
        &[],
        activation_checkpoint.block_number,
    );
    if !bound_root.eq_ignore_ascii_case(expected_root) {
        die(format!(
            "post-deploy check FAILED: manager participant root {bound_root} != signed snapshot \
             root {expected_root}"
        ));
    }
    let expected_members = reg["member_count"]
        .as_u64()
        .unwrap_or_else(|| die("staged record missing member_count"));
    let expected_delegates = reg["active_delegate_count"]
        .as_u64()
        .unwrap_or_else(|| die("staged record missing active_delegate_count"));
    let bound_participants = cast_call_at(
        rpc,
        &manager,
        "activeParticipantCount()(uint32)",
        &[],
        activation_checkpoint.block_number,
    );
    let bound_members = cast_call_at(
        rpc,
        &manager,
        "activeMemberCount()(uint8)",
        &[],
        activation_checkpoint.block_number,
    );
    let bound_delegates = cast_call_at(
        rpc,
        &manager,
        "activeDelegateCount()(uint32)",
        &[],
        activation_checkpoint.block_number,
    );
    if bound_participants != (expected_members + expected_delegates).to_string()
        || bound_members != expected_members.to_string()
        || bound_delegates != expected_delegates.to_string()
    {
        die(format!(
            "post-deploy check FAILED: manager counts participant={bound_participants}, \
             member={bound_members}, delegate={bound_delegates}; signed snapshot requires \
             participant={}, member={expected_members}, delegate={expected_delegates}",
            expected_members + expected_delegates
        ));
    }
    let active_count = usize::try_from(expected_members + expected_delegates)
        .unwrap_or_else(|_| die("signed participant count does not fit usize"));
    let member_count = usize::try_from(expected_members)
        .unwrap_or_else(|_| die("signed member count does not fit usize"));
    let pk_gs =
        settlement_reg_string_vec(&reg, "member_pk_gs", active_count).unwrap_or_else(|e| die(e));
    let recipients =
        settlement_reg_string_vec(&reg, "recipients", active_count).unwrap_or_else(|e| die(e));
    for slot in 0..member_count {
        let bound_recipient = cast_call_at(
            rpc,
            &manager,
            "registeredRecipientOf(bytes32)(address)",
            &[&pk_gs[slot]],
            activation_checkpoint.block_number,
        );
        let bound_index = cast_call_at(
            rpc,
            &manager,
            "registeredMemberIndexPlusOne(bytes32)(uint256)",
            &[&pk_gs[slot]],
            activation_checkpoint.block_number,
        );
        let recipient_is_member = cast_call_at(
            rpc,
            &manager,
            "isMemberRecipient(address)(bool)",
            &[&recipients[slot]],
            activation_checkpoint.block_number,
        );
        if !strip0x(&bound_recipient).eq_ignore_ascii_case(&strip0x(&recipients[slot]))
            || bound_index != (slot + 1).to_string()
            || recipient_is_member != "true"
        {
            die(format!(
                "post-deploy check FAILED: signed cosigner slot {slot} pk_g {} / recipient {} \
                 was not preserved exactly (recipient={bound_recipient}, index={bound_index}, \
                 memberRecipient={recipient_is_member})",
                pk_gs[slot], recipients[slot]
            ));
        }
    }

    // Reported, not asserted: the floor is enforced by the manager's own constructor off-devnet
    // (`CHALLENGE_PERIOD_SECS_FLOOR`), so re-checking it here would duplicate a gate rather than
    // add one — but an operator must be told, because it is the delay before `settle` can succeed.
    let challenge_period = cast_call_at(
        rpc,
        &manager,
        "challengePeriod()(uint64)",
        &[],
        activation_checkpoint.block_number,
    );

    // One final reread proves every historical call above came from one still-current durable
    // authority. If `finalized` advanced or the stored height changed while the checklist ran,
    // keep PREPARED and repeat all reads from the new checkpoint rather than mixing heads.
    require_stable_durable_l1_checkpoint(rpc, &activation_checkpoint);

    // Complete the PREPARED freeze. `save_state` is atomic + fsync-backed; only after ACTIVE lands
    // may the convenience address file announce success. The join gate was already closed before
    // broadcast, so a crash at either boundary remains fail-closed.
    activate_settlement_binding(
        &mut state,
        &reg,
        &rollup,
        &verifier,
        &manager,
        &materializer,
        Some(activation_checkpoint),
        Some(runtime_code_hashes),
    );
    write_json(
        "settlement.json",
        &serde_json::json!({
            "manager": manager,
            "verifier": verifier,
            "rollup": rollup,
            "close_funding_materializer": materializer,
            "backing_mle_core": backing_mle_core,
            "backing_mle_adapter": backing_mle_adapter,
            "mle_v2_cores": mle_v2_cores,
            "mle_v2_adapters": mle_v2_adapters,
            "activation_checkpoint": activation_checkpoint,
            "runtime_code_hashes": runtime_code_hashes,
        }),
    );
    println!(
        "deploy-settlement OK (real chain {chain_id}): manager={manager}, verifier={verifier}, \
         materializer={materializer}, rollup={rollup}\n\
         Verified on-chain: rollup validity/withdrawal, all four settlement and the distinct \
         CloseAssetBacking pinned-v2 adapter/core/config bindings match their proof-free \
         configs; channel {channel_id} is registered; the manager is an authorized settlement \
         manager; and participant root/count match the signed live snapshot, recorded as the \
         deployment snapshot in cli_state.json (delegates keep joining after it). All \
         activation reads were pinned to finalized block {} ({}).\n\
         The manager is attached to the EXISTING backing rollup {rollup}; no escrow moved and no \
         replacement rollup was created.\n\
         NOTE: this manager's challenge period is {challenge_period} seconds (read back from the \
         chain) — off-devnet a close takes that long to finalize, by design.",
        activation_checkpoint.block_number, activation_checkpoint.block_hash,
    );
}
