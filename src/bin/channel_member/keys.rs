//! Co-signer key material: provenance, derivation, the key registry and exit recipients.

use super::*;

/// Env var naming the FILE that holds this host's co-signer master secret (production).
///
/// SECURITY: the env carries only a PATH — a path is not a secret, so it is safe for the variable
/// to be visible in `ps -E` / `/proc/PID/environ` and to be inherited by the ~27 `cast`
/// subprocesses. The secret itself is reachable only through the filesystem, where unix
/// permissions protect it AND can be verified (see `load_cosigner_master`). An env var holding the
/// secret DIRECTLY was rejected for exactly the inheritance/visibility reason
/// (doc/tasks/cosigner-key-provenance.md §4.1).
pub(crate) const COSIGNER_KEYFILE_ENV: &str = "INTMAX_COSIGNER_KEYFILE";

/// Env var that OPTS IN to the fully-derivable, publicly-known test keys.
///
/// SECURITY: deliberately long and screaming. There is NO default, NO precedence rule and NO
/// truthiness parsing — the only accepted value is the exact string "1", and setting it TOGETHER
/// with `COSIGNER_KEYFILE_ENV` is a hard error rather than a downgrade. A correctly provisioned
/// production host therefore cannot be silently reverted to test keys: adding this flag there is
/// an OUTAGE, not a weakening (doc/tasks/cosigner-key-provenance.md §5.5).
pub(crate) const INSECURE_KEYS_ENV: &str = "INTMAX_INSECURE_DETERMINISTIC_KEYS";

/// Domain tag folded in when normalising the operator's key file to a 32-byte master.
pub(crate) const KDF_MASTER_DOMAIN: &[u8] = b"INTMAX3/CLI-COSIGNER-MASTER/v1";
/// Domain tag folded in when deriving a per-label key seed from the master.
///
/// SECURITY: distinct from `KDF_MASTER_DOMAIN` so a master value can never collide with a
/// per-slot seed. Keccak is a sponge, so there is no length-extension concern in either step.
pub(crate) const KDF_SLOT_DOMAIN: &[u8] = b"INTMAX3/CLI-COSIGNER-KEYS/v1";

/// Where this process's co-signer key material comes from. Resolved EXACTLY ONCE per process
/// (`OnceLock` below) so two calls in one invocation can never disagree about provenance.
pub(crate) enum KeyProvenance {
    /// Production: every key is derived by KDF from an operator-provisioned external secret.
    ///
    /// SECURITY: `Zeroizing` wipes the master on drop, and this variant deliberately has no
    /// `Debug`/`Display` — the master must never be formattable into a log line, a `die` message
    /// or a panic payload.
    Master(zeroize::Zeroizing<[u8; 32]>),
    /// TEST ONLY: the legacy `seed_from_u64` derivation, whose outputs are computable by anyone
    /// who can read this public repository.
    InsecureDeterministic,
}

/// SECURITY (the whole point of this module): key material must come from an EXTERNAL SECRET,
/// never from a compile-time constant. `CLI_COSIGNER_SEED_BASE` used to be that constant, which
/// meant every co-signer private key of every CLI/API-driven channel was derivable from the public
/// source tree — full N-of-N custody of channel funds for any reader of the repo. Full analysis,
/// including what a code fix can NOT undo for already-created channels, is in
/// doc/tasks/cosigner-key-provenance.md.
///
/// FAIL CLOSED: this function has no fallback branch. Every unconfigured, ambiguously configured
/// or malformed state calls `die`. Forgetting to provision a host makes the CLI stop working
/// loudly; it can never make it work insecurely and silently.
pub(crate) fn key_provenance() -> &'static KeyProvenance {
    static PROVENANCE: std::sync::OnceLock<KeyProvenance> = std::sync::OnceLock::new();
    PROVENANCE.get_or_init(|| {
        let keyfile = std::env::var(COSIGNER_KEYFILE_ENV).ok().filter(|s| !s.is_empty());
        let insecure = std::env::var(INSECURE_KEYS_ENV).ok().filter(|s| !s.is_empty());
        match (keyfile, insecure) {
            // SECURITY: ambiguous provenance is REFUSED, never resolved by precedence. This is
            // what makes the insecure flag an outage rather than a downgrade on a provisioned
            // production host.
            (Some(_), Some(_)) => die(format!(
                "{COSIGNER_KEYFILE_ENV} and {INSECURE_KEYS_ENV} are BOTH set — refusing to guess \
                 which key material to use. Unset one. (If this is production, unset \
                 {INSECURE_KEYS_ENV}.)"
            )),
            (Some(path), None) => KeyProvenance::Master(load_cosigner_master(&path)),
            (None, Some(flag)) => {
                // SECURITY: exact-match only. No truthiness parsing — "0", "false", "no" and any
                // typo DIE rather than being interpreted, in either direction.
                if flag != "1" {
                    die(format!(
                        "{INSECURE_KEYS_ENV} must be exactly \"1\" to opt in to insecure test keys \
                         (got {flag:?}); it is not parsed for truthiness"
                    ));
                }
                eprintln!(
                    "\n\
                     !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n\
                     !! INSECURE DETERMINISTIC KEYS ARE ACTIVE ({INSECURE_KEYS_ENV}=1).\n\
                     !! Every co-signer private key this process uses is derived from a constant\n\
                     !! in a PUBLIC repository and is computable by anyone. Any channel created,\n\
                     !! signed or closed by this process offers NO custody of funds whatsoever.\n\
                     !! TESTS ONLY. If you are seeing this on a deployed host, STOP: set\n\
                     !! {COSIGNER_KEYFILE_ENV} instead and treat existing channels as compromised.\n\
                     !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n"
                );
                KeyProvenance::InsecureDeterministic
            }
            (None, None) => die(format!(
                "no co-signer key material configured: set {COSIGNER_KEYFILE_ENV}=/path/to/secret \
                 (a file with 0600 permissions containing >=32 bytes of hex, e.g. `umask 077; \
                 openssl rand -hex 32 > .claude/cosigner.key`). REFUSING to fall back to derived \
                 keys — the old constant-seeded keys were publicly computable. Tests may set \
                 {INSECURE_KEYS_ENV}=1 instead. See doc/tasks/cosigner-key-provenance.md"
            )),
        }
    })
}

/// Read + fail-closed-validate the operator's co-signer master secret.
///
/// SECURITY: every rejection below is a `die`, and NONE of the `die` messages contain file
/// CONTENTS — they name the env var and the path only (a path is not a secret). The decoded bytes
/// live in `Zeroizing` buffers and are never formatted, printed or returned in an error.
pub(crate) fn load_cosigner_master(path: &str) -> zeroize::Zeroizing<[u8; 32]> {
    let meta = std::fs::metadata(path).unwrap_or_else(|e| {
        die(format!(
            "{COSIGNER_KEYFILE_ENV}={path}: cannot stat co-signer key file: {e}"
        ))
    });
    if !meta.is_file() {
        die(format!("{COSIGNER_KEYFILE_ENV}={path}: not a regular file"));
    }
    // SECURITY: a world- or group-readable key file is the same class of bug this whole change
    // exists to remove, so it is REFUSED rather than warned about.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            die(format!(
                "{COSIGNER_KEYFILE_ENV}={path}: permissions are {mode:04o}; the co-signer key file \
                 must not be group- or world-readable. Run: chmod 600 {path}"
            ));
        }
    }
    let raw = zeroize::Zeroizing::new(std::fs::read_to_string(path).unwrap_or_else(|e| {
        die(format!(
            "{COSIGNER_KEYFILE_ENV}={path}: cannot read co-signer key file: {e}"
        ))
    }));
    let trimmed = raw.trim();
    let trimmed = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    // NOTE: the decode error is deliberately NOT propagated — `hex::FromHexError` renders the
    // offending character, which is key material.
    let bytes = zeroize::Zeroizing::new(hex::decode(trimmed).unwrap_or_else(|_| {
        die(format!(
            "{COSIGNER_KEYFILE_ENV}={path}: contents are not valid hex (expected >=32 bytes of \
             hex, optionally 0x-prefixed)"
        ))
    }));
    if bytes.len() < 32 {
        die(format!(
            "{COSIGNER_KEYFILE_ENV}={path}: only {} bytes of key material; at least 32 are \
             required (an empty or truncated key file is refused)",
            bytes.len()
        ));
    }
    // SECURITY: catches a placeholder file created by `truncate`, a device that reads as zeros, or
    // a hand-written file of `0000...` — all of which would otherwise "work" with a fixed key.
    if bytes.iter().all(|b| *b == 0) {
        die(format!(
            "{COSIGNER_KEYFILE_ENV}={path}: key material is all zeros; refusing to derive keys \
             from a placeholder"
        ));
    }
    let mut buf = Vec::with_capacity(KDF_MASTER_DOMAIN.len() + bytes.len());
    buf.extend_from_slice(KDF_MASTER_DOMAIN);
    buf.extend_from_slice(&bytes);
    let master = zeroize::Zeroizing::new(keccak_hash::keccak(&buf).0);
    zeroize::Zeroize::zeroize(&mut buf);
    master
}

/// Derive the 32-byte keygen seed for the public slot label `label` from the master secret.
///
/// SECURITY: Keccak-256 from `keccak-hash` (already this repo's hash in `falcon_sig`) — no
/// primitive is implemented from scratch. `KDF_SLOT_DOMAIN` separates this from the master
/// normalisation, and the fixed-width little-endian label makes distinct slots' preimages
/// unambiguous.
pub(crate) fn derive_key_seed(master: &[u8; 32], label: u64) -> zeroize::Zeroizing<[u8; 32]> {
    let mut buf = Vec::with_capacity(KDF_SLOT_DOMAIN.len() + 40);
    buf.extend_from_slice(KDF_SLOT_DOMAIN);
    buf.extend_from_slice(master);
    buf.extend_from_slice(&label.to_le_bytes());
    let seed = zeroize::Zeroizing::new(keccak_hash::keccak(&buf).0);
    zeroize::Zeroize::zeroize(&mut buf);
    seed
}

/// Domain tag of the DEPLOYMENT-BOUND per-label derivation (derivation version 2).
///
/// SECURITY: distinct from `KDF_SLOT_DOMAIN` (version 1), so a v1 seed and a v2 seed of one master
/// can never coincide whatever the deployment words are.
pub(crate) const KDF_SLOT_DOMAIN_V2: &[u8] = b"INTMAX3/CLI-COSIGNER-KEYS/v2";

/// The legacy derivation: `keccak(KDF_SLOT_DOMAIN ‖ master ‖ label)`. One keyfile gives the SAME
/// Falcon/BabyBear/Regev keys for slot `s` in every channel and on every deployment.
pub(crate) const KEY_DERIVATION_LEGACY_V1: u32 = 1;
/// The deployment-bound derivation: the preimage also carries (chain id, Rollup, channel id).
pub(crate) const KEY_DERIVATION_DEPLOYMENT_BOUND_V2: u32 = 2;

/// Which derivation the keys of THIS channel directory use, as recorded in `channel_backing.json`
/// by `setup-backing` (the command that pins the channel's Rollup, and the first one of every
/// channel's life).
///
/// SECURITY (hunt-2 T1-7). Nothing a channel member signs names a deployment: the IMCH head digest,
/// the IMCM member-set commitment and the IMCS close id carry no chain id and no contract address.
/// A sig-cluster that has the same keys and the same channel id on two deployments therefore signs
/// heads that verify on both (executed: one cancel proof took effect on two Rollups). Closing that
/// in the protocol needs a deployment word in the signed preimage, i.e. a circuit change. This
/// record is the mitigation that needs none: under version 2 the keys are a function of
/// (master, chain id, Rollup, channel id, label), so a cluster that derives its keys with this
/// binary never has one key on two deployments, and a foreign signature fails the registered IMCM
/// everywhere. It is a rule of the shipped software, not of the protocol: an operator who derives
/// keys elsewhere, or imports them, is not covered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct KeyDerivationRecord {
    pub(crate) version: u32,
    /// L1 chain id the Rollup lives on, read from the RPC `setup-backing` deposited through.
    pub(crate) chain_id: u64,
    /// The Rollup `setup-backing` pinned (`ChannelBacking.rollup`), 20-byte hex.
    pub(crate) rollup: String,
    pub(crate) channel_id: u32,
}

/// The deployment words of a version-2 derivation, parsed and validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyDeployment {
    pub(crate) chain_id: u64,
    pub(crate) rollup: [u8; 20],
    pub(crate) channel_id: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum KeyDerivation {
    LegacyV1,
    DeploymentBoundV2(KeyDeployment),
}

impl KeyDerivationRecord {
    pub(crate) fn deployment_bound(
        chain_id: u64,
        rollup: &str,
        channel_id: u32,
    ) -> Result<Self, String> {
        let record = Self {
            version: KEY_DERIVATION_DEPLOYMENT_BOUND_V2,
            chain_id,
            rollup: format!("0x{}", strip0x(rollup.trim())),
            channel_id,
        };
        record.derivation()?;
        Ok(record)
    }

    /// FAIL CLOSED: an unknown version, a malformed or zero Rollup and a zero chain id are errors,
    /// never a fallback to the legacy derivation.
    pub(crate) fn derivation(&self) -> Result<KeyDerivation, String> {
        match self.version {
            KEY_DERIVATION_LEGACY_V1 => Ok(KeyDerivation::LegacyV1),
            KEY_DERIVATION_DEPLOYMENT_BOUND_V2 => {
                let bytes = hex::decode(strip0x(self.rollup.trim()))
                    .map_err(|_| "key derivation record: rollup is not hex".to_string())?;
                let rollup: [u8; 20] = bytes.try_into().map_err(|_| {
                    "key derivation record: rollup is not a 20-byte address".to_string()
                })?;
                if rollup == [0u8; 20] {
                    return Err("key derivation record: zero rollup".into());
                }
                if self.chain_id == 0 {
                    return Err("key derivation record: zero chain id".into());
                }
                Ok(KeyDerivation::DeploymentBoundV2(KeyDeployment {
                    chain_id: self.chain_id,
                    rollup,
                    channel_id: self.channel_id,
                }))
            }
            other => Err(format!(
                "key derivation record: version {other} is not known to this build (known: \
                 {KEY_DERIVATION_LEGACY_V1}, {KEY_DERIVATION_DEPLOYMENT_BOUND_V2}); refusing to guess"
            )),
        }
    }
}

/// Version-2 seed: `keccak(KDF_SLOT_DOMAIN_V2 ‖ master ‖ chain id ‖ Rollup ‖ channel id ‖ label)`.
///
/// SECURITY: every field is fixed-width (8-byte LE chain id, 20-byte address, 8-byte LE channel
/// id, 8-byte LE label), so two different (deployment, label) tuples never share a preimage.
pub(crate) fn derive_key_seed_v2(
    master: &[u8; 32],
    deployment: &KeyDeployment,
    label: u64,
) -> zeroize::Zeroizing<[u8; 32]> {
    let mut buf = Vec::with_capacity(KDF_SLOT_DOMAIN_V2.len() + 32 + 8 + 20 + 8 + 8);
    buf.extend_from_slice(KDF_SLOT_DOMAIN_V2);
    buf.extend_from_slice(master);
    buf.extend_from_slice(&deployment.chain_id.to_le_bytes());
    buf.extend_from_slice(&deployment.rollup);
    buf.extend_from_slice(&(deployment.channel_id as u64).to_le_bytes());
    buf.extend_from_slice(&label.to_le_bytes());
    let seed = zeroize::Zeroizing::new(keccak_hash::keccak(&buf).0);
    zeroize::Zeroize::zeroize(&mut buf);
    seed
}

/// The keygen seed of `label` under `derivation`.
pub(crate) fn derive_member_key_seed(
    master: &[u8; 32],
    derivation: &KeyDerivation,
    label: u64,
) -> zeroize::Zeroizing<[u8; 32]> {
    match derivation {
        KeyDerivation::LegacyV1 => derive_key_seed(master, label),
        KeyDerivation::DeploymentBoundV2(deployment) => {
            derive_key_seed_v2(master, deployment, label)
        }
    }
}

/// The record `channel_backing.json` carries, if that file exists and has one. Reads the JSON
/// value only (not the whole `ChannelBacking`), so a derivation lookup never depends on the rest
/// of that file's shape.
pub(crate) fn stored_key_derivation_record() -> Result<Option<KeyDerivationRecord>, String> {
    stored_key_derivation_record_at(Path::new(BACKING_FILE))
}

/// [`stored_key_derivation_record`] of the channel directory whose backing file is `path`.
pub(crate) fn stored_key_derivation_record_at(
    path: &Path,
) -> Result<Option<KeyDerivationRecord>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read {BACKING_FILE}: {e}"))?;
    let value: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse {BACKING_FILE}: {e}"))?;
    match value.get(KEY_DERIVATION_FIELD) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(record) => {
            let record: KeyDerivationRecord = serde_json::from_value(record.clone())
                .map_err(|e| format!("parse {BACKING_FILE} `{KEY_DERIVATION_FIELD}`: {e}"))?;
            if record.version == KEY_DERIVATION_DEPLOYMENT_BOUND_V2 {
                let backing_rollup = value.get("rollup").and_then(|v| v.as_str()).unwrap_or("");
                if strip0x(backing_rollup.trim()) != strip0x(record.rollup.trim()) {
                    return Err(format!(
                        "{BACKING_FILE}: `{KEY_DERIVATION_FIELD}` names rollup {} but the backing \
                         names rollup {backing_rollup:?}; the file was edited or mixed from two \
                         channels",
                        record.rollup
                    ));
                }
            }
            Ok(Some(record))
        }
    }
}

/// JSON key of the record inside `channel_backing.json`.
pub(crate) const KEY_DERIVATION_FIELD: &str = "key_derivation";

/// Pure resolution rule, shared by the process-global below and the tests.
///
///   record present          -> that derivation, after checking it is THIS channel's;
///   no record, channel made -> legacy v1 (a channel created before the record existed; its keys
///                              are already registered on L1 and must keep working);
///   no record, no channel   -> error. A new channel must not silently get deployment-free keys,
///                              and a directory with no channel context gives no way to tell.
pub(crate) fn resolve_key_derivation(
    record: Option<&KeyDerivationRecord>,
    channel_state_exists: bool,
    channel_id: u32,
) -> Result<KeyDerivation, String> {
    match record {
        Some(record) => {
            let derivation = record.derivation()?;
            if let KeyDerivation::DeploymentBoundV2(deployment) = &derivation {
                if deployment.channel_id != channel_id {
                    return Err(format!(
                        "{BACKING_FILE} records keys derived for channel {} but this process \
                         operates channel {channel_id} (INTMAX_CHANNEL)",
                        deployment.channel_id
                    ));
                }
            }
            Ok(derivation)
        }
        None if channel_state_exists => Ok(KeyDerivation::LegacyV1),
        None => Err(format!(
            "no key derivation is recorded for this directory: {BACKING_FILE} has no \
             `{KEY_DERIVATION_FIELD}` and no channel ({STATE_FILE}) exists here yet. Keys of a new \
             channel are bound to its deployment (chain id, Rollup, channel id), which \
             `setup-backing <rpc_url> <rollup_addr>` records. Run it with this build, in this \
             directory, before any command that derives a key. Refusing to derive \
             deployment-free keys for a new channel (hunt-2 T1-7)."
        )),
    }
}

/// Env var naming the host-local registry of co-signer keys this keyfile has put into channels.
/// Default: `<INTMAX_COSIGNER_KEYFILE>.registry.json`. It holds public values only (key digests
/// and deployment words).
pub(crate) const COSIGNER_KEY_REGISTRY_ENV: &str = "INTMAX_COSIGNER_KEY_REGISTRY";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RegisteredCosignerKey {
    pub(crate) derivation: u32,
    /// 0 for a legacy v1 channel whose chain id is not recorded anywhere local.
    pub(crate) chain_id: u64,
    pub(crate) rollup: String,
    pub(crate) channel_id: u32,
    pub(crate) slot: u32,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CosignerKeyRegistry {
    pub(crate) schema_version: u32,
    /// `pk_g` hex -> where this host registered it.
    pub(crate) keys: BTreeMap<String, RegisteredCosignerKey>,
}

/// Pure half of the registry guard: `Err` names the first key that is already registered for a
/// different (chain id, Rollup, channel id); otherwise the registry gains the missing entries.
///
/// SECURITY (hunt-2 T1-7, requirement "the same keys are never registered twice"): under the v2
/// derivation two deployments cannot yield one key, so a hit here means the derivation was
/// bypassed, the record was edited, or a legacy v1 keyfile is being reused. Whatever the cause,
/// the outcome it prevents is the one the PoC executed.
pub(crate) fn register_cosigner_keys(
    registry: &mut CosignerKeyRegistry,
    pk_gs: &[String],
    place: &RegisteredCosignerKey,
) -> Result<(), String> {
    for (slot, pk_g) in pk_gs.iter().enumerate() {
        let key = format!("0x{}", strip0x(pk_g));
        if let Some(existing) = registry.keys.get(&key) {
            // A legacy entry has chain id 0 (unknown): it matches on Rollup and channel only.
            let same_chain = existing.chain_id == place.chain_id
                || existing.chain_id == 0
                || place.chain_id == 0;
            if !same_chain
                || strip0x(&existing.rollup) != strip0x(&place.rollup)
                || existing.channel_id != place.channel_id
            {
                return Err(format!(
                    "co-signer key {key} (slot {slot}) is already registered by this keyfile for \
                     chain {} rollup {} channel {} and would now be registered for chain {} rollup \
                     {} channel {}",
                    existing.chain_id,
                    existing.rollup,
                    existing.channel_id,
                    place.chain_id,
                    place.rollup,
                    place.channel_id
                ));
            }
        }
    }
    registry.schema_version = 1;
    for (slot, pk_g) in pk_gs.iter().enumerate() {
        registry
            .keys
            .entry(format!("0x{}", strip0x(pk_g)))
            .or_insert_with(|| RegisteredCosignerKey {
                slot: slot as u32,
                ..place.clone()
            });
    }
    Ok(())
}

/// Run the registry guard for the co-signer keys of the channel in this directory.
///
/// `enforce = true` (channel creation): a conflict, or a registry that cannot be read or written,
/// is fatal. `enforce = false` (a delegate join into a legacy v1 channel that already exists on
/// L1): the same findings are printed as a SECURITY warning and the join goes on, because refusing
/// would stop a live channel whose keys cannot be changed any more.
///
/// Test keys (`INTMAX_INSECURE_DETERMINISTIC_KEYS`) are public and shared by design: no registry.
pub(crate) fn guard_cosigner_keys_against_reuse(cosigner_pk_gs: &[String], enforce: bool) {
    if !matches!(key_provenance(), KeyProvenance::Master(_)) {
        return;
    }
    let fail = |message: String| {
        if enforce {
            die(format!(
                "REFUSING to create this channel: {message}. The same co-signer keys on two \
                 deployments let a head signed on one take effect on the other (hunt-2 T1-7). \
                 The registry is {COSIGNER_KEY_REGISTRY_ENV} (default: <keyfile>.registry.json)."
            ));
        }
        eprintln!("[keys] SECURITY WARNING (hunt-2 T1-7): {message}");
    };
    let record = match stored_key_derivation_record() {
        Ok(record) => record,
        Err(error) => return fail(error),
    };
    let backing_rollup = fs::read_to_string(BACKING_FILE)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|value| {
            value
                .get("rollup")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_default();
    let place = match &record {
        Some(record) => RegisteredCosignerKey {
            derivation: record.version,
            chain_id: record.chain_id,
            rollup: record.rollup.clone(),
            channel_id: record.channel_id,
            slot: 0,
        },
        None => RegisteredCosignerKey {
            derivation: KEY_DERIVATION_LEGACY_V1,
            chain_id: 0,
            rollup: format!("0x{}", strip0x(backing_rollup.trim())),
            channel_id: channel_id_env(),
            slot: 0,
        },
    };
    if enforce && place.derivation != KEY_DERIVATION_DEPLOYMENT_BOUND_V2 {
        return fail("a new channel must use the deployment-bound key derivation (v2)".into());
    }
    let path = std::env::var(COSIGNER_KEY_REGISTRY_ENV)
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var(COSIGNER_KEYFILE_ENV)
                .ok()
                .filter(|s| !s.is_empty())
                .map(|keyfile| format!("{keyfile}.registry.json"))
        });
    let Some(path) = path else {
        return fail("no co-signer key registry path is configured".into());
    };
    if let Err(error) = update_cosigner_key_registry(Path::new(&path), cosigner_pk_gs, &place) {
        fail(format!("{error} (registry {path})"));
    }
}

/// Read-check-write of the registry file under an exclusive lock, with an atomic replace.
pub(crate) fn update_cosigner_key_registry(
    path: &Path,
    pk_gs: &[String],
    place: &RegisteredCosignerKey,
) -> Result<(), String> {
    let lock_path = PathBuf::from(format!("{}.lock", path.display()));
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(&lock_path)
        .map_err(|e| format!("open registry lock: {e}"))?;
    #[cfg(unix)]
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err("lock co-signer key registry".into());
    }
    let mut registry: CosignerKeyRegistry = match fs::read_to_string(path) {
        Ok(raw) => {
            serde_json::from_str(&raw).map_err(|e| format!("parse co-signer key registry: {e}"))?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            CosignerKeyRegistry::default()
        }
        Err(error) => return Err(format!("read co-signer key registry: {error}")),
    };
    let before = registry.keys.len();
    register_cosigner_keys(&mut registry, pk_gs, place)?;
    if registry.keys.len() != before || !path.exists() {
        let bytes = serde_json::to_vec_pretty(&registry).map_err(|e| e.to_string())?;
        let temp = PathBuf::from(format!("{}.tmp.{}", path.display(), std::process::id()));
        fs::write(&temp, &bytes).map_err(|e| format!("write co-signer key registry: {e}"))?;
        #[cfg(unix)]
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod co-signer key registry: {e}"))?;
        fs::rename(&temp, path).map_err(|e| format!("replace co-signer key registry: {e}"))?;
    }
    drop(lock);
    Ok(())
}

pub(crate) static KEY_DERIVATION: std::sync::OnceLock<KeyDerivation> = std::sync::OnceLock::new();

thread_local! {
    /// Set only inside [`with_sibling_key_derivation`]: the derivation of ANOTHER channel
    /// directory whose state this process is reading.
    static SIBLING_KEY_DERIVATION: std::cell::RefCell<Option<KeyDerivation>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `f` with member keys derived for the SIBLING channel `channel_id` whose directory is
/// `dir`, then restore this process's own derivation.
///
/// WHY: operator keys are derived per (chain id, Rollup, channel id) (hunt-2 T1-7), so the keys
/// of channel B are not the keys of channel A even from one keyfile. Phase 1 of an inter-channel
/// transfer (`cosign-inter-transfer`, cwd = source A) validates the destination's credit on an
/// in-memory copy of B before A's debit commits; that validation decrypts B's own balances
/// (credit-safety bounds, capacity) and builds the homomorphic add, which needs B's keys. Without
/// this scope it derived A's keys for B's slots and refused every transfer on a keyfile chain
/// with "credit-safety key mismatch" (found by the 2026-12-18 public-chain rehearsal).
///
/// SECURITY: the scope wraps READ-ONLY validation of B only. Nothing inside it signs: no
/// `ledgered_state_signature` call for B exists in phase 1, B's state is dropped unsaved, and the
/// destination's signatures are made by `cosign-inter-credit` in B's own process. A's signing
/// must stay OUTSIDE the scope (it would otherwise sign A's head with B's keys and fail N-of-N).
/// The derivation comes from B's own durable record in `dir`, never from a request. Under
/// `INTMAX_INSECURE_DETERMINISTIC_KEYS` keys do not depend on the derivation and this is a no-op.
pub(crate) fn with_sibling_key_derivation<T>(
    dir: &Path,
    channel_id: u32,
    f: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            SIBLING_KEY_DERIVATION.with(|slot| *slot.borrow_mut() = None);
        }
    }
    if matches!(key_provenance(), KeyProvenance::InsecureDeterministic) {
        return f();
    }
    let record = stored_key_derivation_record_at(&dir.join(BACKING_FILE))
        .unwrap_or_else(|e| die(format!("sibling channel {channel_id}: {e}")));
    let derivation =
        resolve_key_derivation(record.as_ref(), dir.join(STATE_FILE).exists(), channel_id)
            .unwrap_or_else(|e| die(format!("sibling channel {channel_id}: {e}")));
    SIBLING_KEY_DERIVATION.with(|slot| {
        if slot.borrow().is_some() {
            die("sibling key derivation scopes must not nest");
        }
        *slot.borrow_mut() = Some(derivation);
    });
    let _reset = Reset;
    f()
}

/// The derivation of this process's channel directory, resolved once (one process operates one
/// channel in one working directory).
pub(crate) fn key_derivation() -> &'static KeyDerivation {
    KEY_DERIVATION.get_or_init(|| {
        let record = stored_key_derivation_record().unwrap_or_else(|e| die(e));
        let derivation =
            resolve_key_derivation(record.as_ref(), Path::new(STATE_FILE).exists(), channel_id_env())
                .unwrap_or_else(|e| die(e));
        if record.is_none() {
            eprintln!(
                "[keys] SECURITY NOTE: this channel pre-dates deployment-bound key derivation \
                 (no `{KEY_DERIVATION_FIELD}` in {BACKING_FILE}). Its keys use the legacy v1 \
                 derivation, which does not depend on the deployment: NEVER register this keyfile's \
                 keys for the same channel id on another Rollup (hunt-2 T1-7)."
            );
        }
        derivation
    })
}

/// `setup-backing` only: decide the record of the channel being backed and make it this process's
/// derivation BEFORE any key is derived.
///
///   - a channel already exists here (re-run): its record is kept as it is, including "none"
///     (legacy v1). A v2 record that names another deployment is refused: those keys belong there.
///   - no channel yet: a fresh v2 record for (chain id of `rpc`, `rollup`, this channel id).
///   - `INTMAX_INSECURE_DETERMINISTIC_KEYS` set: no record. Test keys ignore the derivation, and
///     the files test fixtures are built from stay byte-identical.
pub(crate) fn establish_key_derivation_for_backing(
    chain_id: u64,
    rollup: &str,
) -> Option<KeyDerivationRecord> {
    let insecure = std::env::var(INSECURE_KEYS_ENV)
        .ok()
        .filter(|s| !s.is_empty())
        .is_some();
    let stored = stored_key_derivation_record().unwrap_or_else(|e| die(e));
    let candidate = KeyDerivationRecord::deployment_bound(chain_id, rollup, channel_id_env())
        .unwrap_or_else(|e| die(format!("setup-backing: {e}")));
    let record = if Path::new(STATE_FILE).exists() {
        if let Some(stored) = &stored {
            if stored.version == KEY_DERIVATION_DEPLOYMENT_BOUND_V2 && *stored != candidate {
                die(format!(
                    "setup-backing: this channel's keys are derived for chain {} rollup {} channel \
                     {}; refusing to back it against chain {chain_id} rollup {rollup} channel {}. \
                     A channel on another deployment needs its own directory (and gets its own keys).",
                    stored.chain_id, stored.rollup, stored.channel_id, candidate.channel_id
                ));
            }
        }
        stored
    } else if insecure {
        None
    } else {
        Some(candidate)
    };
    if !insecure {
        let derivation = match &record {
            Some(record) => record.derivation().unwrap_or_else(|e| die(e)),
            None => KeyDerivation::LegacyV1,
        };
        if *KEY_DERIVATION.get_or_init(|| derivation.clone()) != derivation {
            die("setup-backing: a key was derived before the channel's key derivation was fixed");
        }
    }
    record
}

/// Refuse to bind THIS channel's keys to a deployment other than the one they were derived for.
/// Called wherever the binary fixes or re-checks its settlement authority (`deploy-settlement`,
/// `require_active_settlement_binding`), with the chain id of the RPC in use and the Rollup of the
/// durable binding / backing. Legacy v1 channels have no deployment words to compare.
pub(crate) fn require_key_derivation_for_deployment(
    chain_id: u64,
    rollup: &str,
    channel_id: u32,
    what: &str,
) {
    let Some(record) = stored_key_derivation_record().unwrap_or_else(|e| die(e)) else {
        return;
    };
    if record.version != KEY_DERIVATION_DEPLOYMENT_BOUND_V2 {
        return;
    }
    if record.chain_id != chain_id
        || strip0x(record.rollup.trim()) != strip0x(rollup.trim())
        || record.channel_id != channel_id
    {
        die(format!(
            "{what}: this channel's keys are derived for chain {} rollup {} channel {}, not for \
             chain {chain_id} rollup {rollup} channel {channel_id}. Refusing: the same keys must \
             never be registered on two deployments (hunt-2 T1-7).",
            record.chain_id, record.rollup, record.channel_id
        ));
    }
}

/// The deployment digest that every head of THIS channel directory names, and the only one this
/// process signs for: `deployment_digest(chain id, Rollup)` (hunt-2 T1-7).
///
///   - `INTMAX_INSECURE_DETERMINISTIC_KEYS`: the local devnet digest (chain 31337, where the Rollup
///     address is not part of the digest). Those keys are refused on every other chain at
///     `deploy-settlement`, and `setup-backing` writes no record under that flag.
///   - operator keyfile: the chain id and Rollup of the version-2 key-derivation record that
///     `setup-backing` wrote into `channel_backing.json` (the chain id it read from the RPC it
///     deposited through, and the Rollup it pinned). `stored_key_derivation_record` already refuses
///     a record whose Rollup differs from the backing's.
///   - operator keyfile without that record (a channel created before the record existed): an
///     error. Its chain id is recorded nowhere, and its heads were signed under the IMCH layout
///     without a deployment word, so none of them is a valid head any more.
///
/// SECURITY: the value comes from this directory's durable record and the process environment,
/// never from a request, a payload or a peer's state. No command takes it as an argument.
pub(crate) fn channel_deployment() -> Result<Bytes32, String> {
    if matches!(key_provenance(), KeyProvenance::InsecureDeterministic) {
        return Ok(intmax3_zkp::common::channel::devnet_deployment());
    }
    let record = stored_key_derivation_record()?.ok_or_else(|| {
        format!(
            "this channel directory records no deployment: {BACKING_FILE} has no \
             `{KEY_DERIVATION_FIELD}`. Every channel state names the deployment (chain id, \
             Rollup) it lives on, which `setup-backing <rpc_url> <rollup_addr>` records; a \
             channel created before that record existed cannot be signed for by this build \
             (hunt-2 T1-7)"
        )
    })?;
    match record.derivation()? {
        KeyDerivation::DeploymentBoundV2(deployment) => {
            let rollup = Address::from_bytes_be(&deployment.rollup)
                .map_err(|e| format!("key derivation record: rollup: {e}"))?;
            Ok(intmax3_zkp::common::channel::deployment_digest(
                deployment.chain_id,
                rollup,
            ))
        }
        KeyDerivation::LegacyV1 => Err(format!(
            "{BACKING_FILE} records the legacy (deployment-free) key derivation: this channel \
             names no deployment and cannot be signed for by this build (hunt-2 T1-7)"
        )),
    }
}

/// THE SINGLE BIRTH POINT of every `MemberKeys` in this binary.
///
/// `seed` is NO LONGER key material: under `KeyProvenance::Master` it is a PUBLIC SLOT LABEL fed
/// into the KDF, which is why the persisted `ControlledMember.keygen_seed` field keeps its `u64`
/// on-disk shape (no `cli_state.json` migration) while the actual secret moves out of the source
/// tree.
///
/// SECURITY (why this MUST stay the only constructor): the Phase-3 finding-7 incident was caused
/// by a SECOND derivation existing beside this one, so `export-reg-record` registered one member
/// set on L1 while `withdraw` proved against another. `cmd_gen_contribution` and the delegate-send
/// reconstruction used to call `MemberKeys::generate` inline for exactly that reason; they now go
/// through here. INVARIANT: every `MemberKeys::generate` hit in this file must be INSIDE this
/// function (currently two — one per provenance arm). A hit anywhere else is a second derivation
/// and must be rejected in review.
pub(crate) fn keys_for(seed: u64) -> MemberKeys {
    match key_provenance() {
        KeyProvenance::Master(master) => {
            // Production: derive the per-slot identity in memory every time. The NTRU keygen
            // (~455 ms) is paid per invocation on purpose — the ONLY persistent secret is the
            // operator's external keyfile, and caching a derived signing key to disk beside
            // cli_state would newly expose it at rest. A long-lived signing process (not a
            // per-co-sign CLI spawn) is the right place to amortize keygen in production.
            //
            // SECURITY (hunt-2 T1-7): the seed depends on the channel's recorded derivation. A
            // channel created by this build is deployment-bound (v2); a channel created before
            // the record existed keeps its legacy v1 keys. See `KeyDerivationRecord`.
            // Inside `with_sibling_key_derivation` the keys are the sibling channel's.
            let sibling = SIBLING_KEY_DERIVATION.with(|slot| slot.borrow().clone());
            let derivation = match &sibling {
                Some(derivation) => derivation,
                None => key_derivation(),
            };
            MemberKeys::generate(&mut StdRng::from_seed(*derive_member_key_seed(
                master, derivation, seed,
            )))
        }
        // SECURITY: reachable ONLY via an explicit `INTMAX_INSECURE_DETERMINISTIC_KEYS=1`, which
        // printed the banner in `key_provenance`. Publicly computable by construction.
        KeyProvenance::InsecureDeterministic => {
            // These identities derive from a PUBLIC constant and are worthless, so caching the NTRU
            // basis on disk leaks nothing. The relay spawns one CLI per co-sign, so without a cache
            // every co-sign re-ran NTRU keygen (~455 ms) for EVERY controlled co-signer — the
            // dominant `cosign` cost (measured ~2.6 s for a 3-of-3 cluster). Cache each drawn
            // sig_seed's basis so later co-signs reconstruct the identical key in microseconds.
            MemberKeys::generate_with_falcon(
                &mut StdRng::seed_from_u64(seed),
                cached_insecure_falcon,
            )
        }
    }
}

/// Directory for cached NTRU bases of `INTMAX_INSECURE_DETERMINISTIC_KEYS` identities. Relative to
/// the CLI's cwd (the per-channel working dir), like `FALCON_AGG_CACHE_DIR`.
pub(crate) const FALCON_KEY_CACHE_DIR: &str = "falcon_key_cache";

/// Load (or generate and persist) the NTRU keypair for `sig_seed` from the insecure-mode basis
/// cache, reconstructing the EXACT key without re-running `ntru_gen`. A missing/corrupt/mismatched
/// entry falls back to a fresh `from_seed` (and rewrites the cache), so correctness never depends
/// on the cache. NEVER used under a production master key — see `keys_for`.
pub(crate) fn cached_insecure_falcon(
    sig_seed: [u8; 32],
) -> std::sync::Arc<intmax3_zkp::falcon_sig::FalconKeys> {
    use intmax3_zkp::falcon_sig::FalconKeys;
    let path =
        std::path::Path::new(FALCON_KEY_CACHE_DIR).join(format!("{}.ntru", hex::encode(sig_seed)));
    // Cache file layout: [32-byte pk_g][NTRU basis bytes]. On load we reconstruct the key from the
    // basis (FFT + LDL only — no `ntru_gen`) and re-derive its pk_g, then require it to equal the
    // stored pk_g. That consistency check is cheap (~ms, NOT keygen) and rejects a corrupted basis;
    // any miss falls back to a full `from_seed` keygen and rewrites the cache, so correctness never
    // depends on the file being present or intact.
    if let Ok(bytes) = fs::read(&path) {
        if bytes.len() > 32 {
            if let Ok(keys) = FalconKeys::from_insecure_ntru_basis_bytes(&bytes[32..]) {
                if keys.pk_g().to_bytes_be() == bytes[..32] {
                    return std::sync::Arc::new(keys);
                }
            }
        }
        // Fall through: corrupt/mismatched entry is regenerated below.
    }
    let keys = FalconKeys::from_seed(sig_seed);
    if fs::create_dir_all(FALCON_KEY_CACHE_DIR).is_ok() {
        // Best-effort: a write failure only forfeits the speedup, never correctness.
        let mut blob = keys.pk_g().to_bytes_be();
        blob.extend_from_slice(&keys.insecure_ntru_basis_bytes());
        let _ = fs::write(&path, blob);
    }
    std::sync::Arc::new(keys)
}

/// The CLI's canonical keygen seed base for cosigner slots.
///
/// SECURITY (Phase-3 review finding 7, CLOSED in Phase 4): the CLI's Falcon identities used to
/// come from a SECOND derivation (`falcon_seed_for`) that lived beside `keys_for` and silently
/// disagreed with what `build_channel_withdrawal` derived, so `export-reg-record` registered one
/// member set on L1 while `withdraw` proved against another (fail-closed, but the channel became
/// unclosable). There is now ONE derivation: `keys_for(CLI_COSIGNER_SEED_BASE + slot)` produces a
/// `MemberKeys` whose OWN Falcon key is the identity every path uses — `close`, `cancel-close`,
/// `export-reg-record` and `withdraw` all read it off the same object, and
/// `build_channel_withdrawal` takes the `MemberKeys` rather than a seed slice.
///
/// SECURITY (CRITICAL, fixed): this constant used to BE the key material — `keys_for` seeded the
/// keygen RNG with it directly, so every co-signer's Falcon/BabyBear/Regev SECRET key of every
/// CLI- and API-driven channel was computable by anyone who could read this public repository.
/// That is full N-of-N custody of channel funds. It is now only a PUBLIC SLOT LABEL fed into a
/// KDF over an operator-provisioned external secret (see `key_provenance` / `keys_for`).
///
/// A code fix does NOT un-compromise channels created before it: their `pk_g` values are already
/// bound in `ChannelRecord.member_pk_gs` on L1 and in every signed snapshot. Those member sets
/// must be drained and retired operationally — see doc/tasks/cosigner-key-provenance.md §2.
pub(crate) const CLI_COSIGNER_SEED_BASE: u64 = 0xC1_0000;

// NOTE (detached close signing). Two helpers used to live here and are deleted:
//   * `cli_falcon_keys(active)` — refcounted handles on the CLI cosigners' Falcon SECRET keys,
//     derived by `close` and `cancel-close` so those commands could re-mint the N-of-N signature
//     set. They now consume the detached cosignatures the head state already carries, so NO
//     close-lifecycle path in this binary derives a signing key.
//   * `cli_cosigner_keys(active)` — its only caller.
// The surviving key derivations are `cli_members()` (channel genesis, which is legitimately the
// N members), the co-SIGNING commands (each holds the slots it controls, via
// `keys_for(c.keygen_seed)`), and `cli_active_keys()` (PUBLIC values for `export-reg-record` /
// `withdraw`). See doc/tasks/close-detached-signing-design.md.

/// The channel's ACTIVE participant key material in slot order for the close-lifecycle paths: the 3
/// CLI co-signing members (slots 0..3) FOLLOWED BY the delegate (slot 3). The delegate uses
/// `keys_for(DELEGATE_SEED)` — the SAME identity `gen-contribution <bal> <DELEGATE_SEED>` produces
/// — so the on-chain registration (member set + delegate) matches the channel state `init` builds.
/// `member_count = TEST_ACTIVE_MEMBERS = 3`, `delegate_count = 1` in the CHANNEL STATE. Used by
/// `export-reg-record` and `withdraw`, which under Option B register the COSIGNER slice only (L1
/// registration never carries delegates; the delegate is authenticated by the cosigner-signed H1
/// slot tree).
pub(crate) fn cli_active_keys() -> Vec<MemberKeys> {
    let mut v: Vec<MemberKeys> = cli_slots()
        .into_iter()
        .map(|slot| keys_for(CLI_COSIGNER_SEED_BASE + slot as u64))
        .collect();
    v.push(keys_for(delegate_seed()));
    v
}

/// The keygen LABEL of the DEMO delegate — the identity `gen-contribution <bal> <DELEGATE_SEED>`
/// produces. INTENTIONALLY SIMPLE: one reader, so `cli_active_keys` and the claim-identity
/// resolution below can never disagree about which label the demo delegate uses.
///
/// NOTE: a REAL browser delegate does NOT have a label here at all — it generates its own key with
/// `wallet_keygen` and the secret never leaves the browser. See `claim_keys_for_slot`.
pub(crate) fn delegate_seed() -> u64 {
    std::env::var("DELEGATE_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
}

pub(crate) fn member_info_for(slot: u32, keys: &MemberKeys) -> MemberInfo {
    MemberInfo {
        slot,
        pk_g: keys.pk_g(),
        pk_b: keys.pk_b(),
        regev_pk: keys.regev_pk.clone(),
    }
}

/// Env name of the per-slot GENESIS leaf-recipient override consumed by `create_channel`.
pub(crate) fn cosigner_recipient_env(slot: u32) -> String {
    format!("CLI_RECIPIENT_SLOT_{slot}")
}

/// Pure configuration validation, shared by pre-deposit admission and genesis construction.
/// Only the explicitly insecure key mode may use synthetic defaults. An explicit address is
/// still required to be nonzero in that mode so malformed settings never silently fall back.
pub(crate) fn resolve_cosigner_leaf_recipient(
    channel_id: u32,
    slot: u32,
    configured: Option<&str>,
    allow_test_default: bool,
) -> Result<Address, String> {
    let key = cosigner_recipient_env(slot);
    let Some(raw) = configured else {
        if allow_test_default {
            return Ok(test_recipient_for(channel_id, slot as usize));
        }
        return Err(format!(
            "{key} is required with production co-signer keys: configure this slot's controlled \
             L1 recovery address before setup-backing or init; synthetic defaults cannot recover \
             funds. See doc/tasks/node-presign-recipient-setup.md"
        ));
    };
    let trimmed = raw.trim();
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    // Address::from_hex also accepts short integers by left-padding them. A recovery address
    // setting must instead name the complete address so a truncated configuration is rejected.
    if digits.len() != 40 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!(
            "{key} must contain exactly 20 bytes of hexadecimal address"
        ));
    }
    let address = Address::from_hex(digits)
        .map_err(|error| format!("{key}: not a 20-byte L1 address ({error:?})"))?;
    if address == Address::default() {
        return Err(format!(
            "{key} must be nonzero: a zero recipient cannot recover this slot's funds"
        ));
    }
    // Refuse this channel's known fixture recipients even when copied into explicit settings.
    // This also catches copying another controlled member's default into the current slot.
    if !allow_test_default
        && (0..MAX_SIG_CLUSTER)
            .any(|test_slot| address == test_recipient_for(channel_id, test_slot))
    {
        return Err(format!(
            "{key} is a synthetic test recipient, not a configured recovery address; production \
             co-signer keys cannot use it. See doc/tasks/node-presign-recipient-setup.md"
        ));
    }
    Ok(address)
}

/// The B-1b recipient is fixed inside the signed genesis leaf. Production requires an explicit
/// recovery address for every controlled member; only insecure deterministic fixtures retain
/// the old synthetic fallback. No new key is generated and no operator address is substituted.
/// This function does not read or rewrite recipients in an existing signed channel state.
pub(crate) fn cosigner_leaf_recipient(channel_id: u32, slot: u32) -> Address {
    let key = cosigner_recipient_env(slot);
    let configured = match std::env::var(&key) {
        Ok(raw) => Some(raw),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            die(format!("{key} is not a valid UTF-8 address setting"))
        }
    };
    let allow_test_default = matches!(key_provenance(), KeyProvenance::InsecureDeterministic);
    let address = resolve_cosigner_leaf_recipient(
        channel_id,
        slot,
        configured.as_deref(),
        allow_test_default,
    )
    .unwrap_or_else(|error| die(error));
    if configured.is_some() {
        eprintln!(
            "[recipient] slot {slot} genesis recovery address {} (via {key})",
            address.to_hex()
        );
    }
    address
}

/// Run before creating the initial backing deposit, including zero-allocation cosigner slots:
/// they may receive funds later under the same immutable genesis recipient.
pub(crate) fn preflight_genesis_recipients(channel_id: u32) {
    for slot in cli_slots() {
        cosigner_leaf_recipient(channel_id, slot);
    }
}
