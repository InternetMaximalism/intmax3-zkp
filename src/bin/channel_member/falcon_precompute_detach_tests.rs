use super::*;

fn digest(byte: u8) -> Bytes32 {
    Bytes32::from_hex(&format!("0x{}", format!("{byte:02x}").repeat(32))).unwrap()
}

/// The finalize-time Falcon precompute must NOT sit on the co-sign critical path: building the
/// batch circuit is ~2 s, and `save_state` runs at the tail of every co-sign that completes an
/// N-of-N set. The spawn must return in well under the circuit-build time.
#[test]
fn detached_precompute_returns_without_waiting_for_the_circuit_build() {
    let dir = std::env::temp_dir().join(format!("falcon-detach-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let started = std::time::Instant::now();
    let spawned = spawn_detached_falcon_precompute_in(digest(0x11), &dir);
    let elapsed = started.elapsed();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(spawned, "no cache present, so a child must be spawned");
    // Circuit build alone is ~2 s; a synchronous precompute could never return this fast.
    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "precompute blocked the caller for {elapsed:?}"
    );
}

/// An already-cached digest (idempotent re-save of the same head) must not fork at all —
/// forking a 2 s child per save would be the old latency in disguise.
#[test]
fn cached_digest_does_not_spawn() {
    let dir = std::env::temp_dir().join(format!("falcon-cached-{}", std::process::id()));
    std::fs::create_dir_all(dir.join(FALCON_AGG_CACHE_DIR)).unwrap();
    std::fs::write(dir.join(falcon_aggregate_path(digest(0x22))), b"stub").unwrap();

    let spawned = spawn_detached_falcon_precompute_in(digest(0x22), &dir);
    let _ = std::fs::remove_dir_all(&dir);

    assert!(!spawned, "cached digest must short-circuit without forking");
}
