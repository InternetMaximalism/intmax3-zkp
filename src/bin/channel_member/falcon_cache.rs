//! The detached worker that precomputes and caches the Falcon aggregate of the current head.

use super::*;

/// Kick off `precompute-falcon-aggregate` as a DETACHED child of this binary and return at once.
///
/// PERF: the Falcon aggregate proof itself is ~0.1 s, but `FalconProverContext::new()` builds the
/// Plonky2 batch circuit (~2 s wall) and every CLI invocation is a fresh process, so running the
/// precompute inline put ~2 s on the critical path of EVERY co-sign that finalized a state — pure
/// latency for the user, with no bearing on the co-sign's correctness (the signature is already
/// complete; the aggregate is only consumed by close/PW/cancel, which fall back to computing it
/// on demand). The digest-keyed cache is idempotent and written atomically (tmp + rename), so a
/// detached child racing a later settlement is safe: whichever finishes first wins and the other
/// finds a valid artifact. If the child fails, the settlement path regenerates the artifact
/// (`cache_falcon_aggregate` falls through to `prove_finalized_state`), so nothing is lost —
/// only the precompute's latency benefit. Inherits cwd + env (INTMAX_CHANNEL, key provenance).
pub(crate) fn spawn_detached_falcon_precompute(digest: Bytes32) {
    spawn_detached_falcon_precompute_in(digest, std::path::Path::new("."));
}

/// `work_dir` is the channel directory holding `cli_state.json` and the cache; the child runs
/// there. Returns whether a child was actually spawned (false = cached / unavailable).
pub(crate) fn spawn_detached_falcon_precompute_in(
    digest: Bytes32,
    work_dir: &std::path::Path,
) -> bool {
    // Already cached (idempotent re-save of the same head): nothing to do, don't even fork.
    if work_dir.join(falcon_aggregate_path(digest)).is_file() {
        return false;
    }
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "[falcon-aggregate] cannot locate own binary ({e}); precompute deferred to settlement"
            );
            return false;
        }
    };
    match std::process::Command::new(exe)
        .arg("precompute-falcon-aggregate")
        // The parent already holds the channel-wide process lock until this command exits.  The
        // detached precompute only reads one atomic snapshot and writes a digest-keyed cache file;
        // it never mutates cli_state.json, so it may safely bypass that lock (and the mutation
        // recovery pass) instead of racing the parent and immediately failing.
        .env(DETACHED_PRECOMPUTE_LOCK_BYPASS_ENV, "1")
        .current_dir(work_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(_child) => {
            // Dropping the handle detaches: the child is reparented on exit and finishes on its
            // own.
            eprintln!("[falcon-aggregate] precompute for state {digest} running detached");
            true
        }
        Err(e) => {
            eprintln!("[falcon-aggregate] spawn failed ({e}); precompute deferred to settlement");
            false
        }
    }
}

pub(crate) fn falcon_aggregate_path(state_digest: Bytes32) -> std::path::PathBuf {
    std::path::Path::new(FALCON_AGG_CACHE_DIR).join(format!(
        "{}.bin",
        state_digest.to_hex().trim_start_matches("0x")
    ))
}

/// Load-or-create the state-scoped Falcon artifact and verify it against the current circuit before
/// returning it. Corrupt or stale bytes are never trusted; they are replaced from the authentic
/// N-of-N signatures still carried by the finalized state.
pub(crate) fn cache_falcon_aggregate(
    ctx: &FalconProverContext,
    record: &ChannelRecord,
    state: &ChannelState,
) -> Result<FalconAggregateProofArtifact, String> {
    let path = falcon_aggregate_path(state.digest);
    if path.is_file() {
        match fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|b| FalconAggregateProofArtifact::from_bytes(&b).map_err(|e| e.to_string()))
            .and_then(|a| {
                ctx.verify_finalized_state_artifact(record, state, &a)
                    .map_err(|e| e.to_string())?;
                Ok(a)
            }) {
            Ok(artifact) => return Ok(artifact),
            Err(e) => eprintln!(
                "[falcon-aggregate] cached artifact {} rejected ({e}); regenerating from the finalized signatures",
                path.display()
            ),
        }
    }

    let artifact = ctx
        .prove_finalized_state(record, state)
        .map_err(|e| e.to_string())?;
    let bytes = artifact.to_bytes().map_err(|e| e.to_string())?;
    fs::create_dir_all(FALCON_AGG_CACHE_DIR).map_err(|e| e.to_string())?;
    let tmp = path.with_extension(format!("bin.tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    eprintln!(
        "[falcon-aggregate] cached state {} → {}",
        state.digest,
        path.display()
    );
    Ok(artifact)
}
