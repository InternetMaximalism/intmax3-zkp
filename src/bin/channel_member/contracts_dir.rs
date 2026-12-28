//! Locating the Foundry `contracts/` checkout the CLI drives.

use super::*;

/// Env override naming the Foundry `contracts/` checkout explicitly.
pub(crate) const CONTRACTS_DIR_ENV: &str = "CONTRACTS_DIR";

/// Locate the Foundry `contracts/` checkout WITHOUT consulting the current working directory.
///
/// LIVENESS (doc/audit/exit-path-facade-sweep.md F4 — the defect this closes): `close`, `claim`,
/// `cancel-close`, `post-close-claim` and `withdraw` used to reach the checkout through the
/// RELATIVE paths `Path::new("contracts/test/data")` and `Command::current_dir("contracts")`. All
/// three product drivers run this binary with `cwd = wallet-live-work/chN` (`api/lib/cli.js`,
/// `hosting/wallet/wallet-relay.js`, `hosting/wallet/wallet-relay-ec2.js`), and that directory has
/// no `contracts/` — so every exit command aborted, and in `close`/`withdraw` it aborted AFTER the
/// multi-minute proof, discarding a finished proof over a path lookup. The Rust E2Es never caught
/// it because they invoke the CLI with `cwd = repo_root()`, the one directory where the relative
/// path happens to resolve.
///
/// The resolution below is NOT new: it is exactly what `deploy-settlement` and `pw-finalize`
/// already did two functions away — an explicit `CONTRACTS_DIR`, else an ancestor search from THE
/// EXECUTABLE. Nothing here reads the cwd, so an exit command behaves identically from any
/// directory.
///
/// Returns `(dir, provenance)` for the diagnostic line; every failure path `die`s.
pub(crate) fn resolve_contracts_dir() -> (std::path::PathBuf, String) {
    match std::env::var(CONTRACTS_DIR_ENV) {
        Ok(raw) if !raw.trim().is_empty() => (
            std::path::PathBuf::from(raw.trim()),
            format!("{CONTRACTS_DIR_ENV} env"),
        ),
        _ => {
            let exe = std::env::current_exe()
                .unwrap_or_else(|e| die(format!("cannot locate this executable: {e}")));
            let repo = exe
                .ancestors()
                .find(|p| p.join("contracts").is_dir())
                .unwrap_or_else(|| {
                    die(format!(
                        "cannot find a contracts/ dir in any ancestor of this executable ({}) — \
                         set {CONTRACTS_DIR_ENV}=<path to the foundry contracts checkout>. \
                         (The cwd is deliberately NOT consulted: every product driver runs this \
                         binary from a per-channel work dir that has no contracts/.)",
                        exe.display()
                    ))
                })
                .to_path_buf();
            (repo.join("contracts"), "executable ancestor search".into())
        }
    }
}

/// Resolve AND validate the contracts checkout an exit command is about to use, then announce it.
///
/// FAIL EARLY, FAIL LOUD (the second half of F4): a wrong or missing checkout used to surface as
/// `stage close_intent.json: No such file or directory` at the `fs::copy` — i.e. after `close` and
/// `withdraw` had already paid for their proof. Wasting a multi-minute proof on a path error is
/// itself the defect, so every exit command calls this BEFORE it loads state or proves anything,
/// and every caller names the forge script it will actually run so a checkout that is present but
/// wrong (an unrelated `contracts/` dir, a checkout without the staging dir) is rejected here
/// rather than mid-pipeline.
///
/// SECURITY: this is a liveness precondition only — it gates NO proof property. It never falls
/// back and never continues on a partial match: an unusable checkout is a `die`, never a warning.
pub(crate) fn require_contracts_dir(cmd: &str, scripts: &[&str]) -> std::path::PathBuf {
    let (dir, provenance) = resolve_contracts_dir();
    let mut missing: Vec<String> = Vec::new();
    if !dir.is_dir() {
        missing.push("the directory itself does not exist".to_string());
    } else {
        if !dir.join("test").join("data").is_dir() {
            missing.push(
                "test/data/ (the staging dir the forge steps read their inputs from)".to_string(),
            );
        }
        for script in scripts {
            if !dir.join(script).is_file() {
                missing.push(format!("{script} (the forge step `{cmd}` runs)"));
            }
        }
    }
    if !missing.is_empty() {
        die(format!(
            "`{cmd}`: {} is not a usable contracts checkout — missing: {}.\n\
             Resolved via {provenance}. Set {CONTRACTS_DIR_ENV}=<path to this repo's contracts/> \
             and re-run.\n\
             REFUSING NOW, BEFORE PROVING: `{cmd}` reaches the checkout only at the very end of \
             its pipeline, so continuing would burn the whole proof and then fail on a path \
             lookup (doc/audit/exit-path-facade-sweep.md F4).",
            dir.display(),
            missing.join(", ")
        ));
    }
    // Observable, not silent: the resolved path is printed BEFORE the heavy work so an operator
    // can see which checkout a live run is about to stage into.
    eprintln!(
        "[{cmd}] contracts dir: {} (via {provenance}; the cwd is not consulted)",
        dir.display()
    );
    dir
}
