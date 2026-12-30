//! Reading and writing the snapshot file under its lock.

use super::*;

pub(super) fn prepare_snapshot_path(path: &Path) -> Result<PathBuf, LiveBalanceServiceError> {
    let path = path.to_path_buf();
    let parent = snapshot_parent(&path);
    fs::create_dir_all(parent).map_err(|e| {
        LiveBalanceServiceError::Snapshot(format!(
            "create snapshot directory {}: {e}",
            parent.display()
        ))
    })?;
    reject_symlink(&path, "snapshot")?;
    Ok(path)
}

pub(super) fn read_snapshot(
    path: &Path,
) -> Result<(LiveBalanceSnapshot, u32), LiveBalanceServiceError> {
    let metadata = fs::metadata(path).map_err(|e| {
        LiveBalanceServiceError::Snapshot(format!("stat snapshot {}: {e}", path.display()))
    })?;
    if !metadata.is_file()
        || metadata.len() < SNAPSHOT_HEADER_BYTES as u64
        || metadata.len() > MAX_SNAPSHOT_BYTES
    {
        return Err(LiveBalanceServiceError::Snapshot(format!(
            "snapshot {} size/type is invalid ({})",
            path.display(),
            metadata.len()
        )));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)
        .and_then(|mut file| file.read_to_end(&mut bytes))
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!("read snapshot {}: {e}", path.display()))
        })?;
    if &bytes[..16] != SNAPSHOT_MAGIC {
        return Err(LiveBalanceServiceError::Snapshot(
            "snapshot magic mismatch".into(),
        ));
    }
    let version = u32::from_le_bytes(bytes[16..20].try_into().expect("fixed header"));
    if version != 2
        && version != 3
        && version != 4
        && version != 5
        && version != LIVE_BALANCE_SNAPSHOT_VERSION
    {
        return Err(LiveBalanceServiceError::Snapshot(format!(
            "unsupported snapshot version {version}"
        )));
    }
    let payload_len = u64::from_le_bytes(bytes[20..28].try_into().expect("fixed header"));
    if payload_len > MAX_SNAPSHOT_BYTES
        || SNAPSHOT_HEADER_BYTES
            .checked_add(payload_len as usize)
            .filter(|expected| *expected == bytes.len())
            .is_none()
    {
        return Err(LiveBalanceServiceError::Snapshot(
            "snapshot payload length is truncated or has trailing data".into(),
        ));
    }
    let expected_checksum = &bytes[28..60];
    let payload = &bytes[SNAPSHOT_HEADER_BYTES..];
    if keccak_hash::keccak(payload).0.as_slice() != expected_checksum {
        return Err(LiveBalanceServiceError::Snapshot(
            "snapshot checksum mismatch".into(),
        ));
    }
    let (disk, consumed) = if version == 2 {
        let (old, consumed) = bincode::serde::decode_from_slice::<LiveBalanceSnapshotV2, _>(
            payload,
            bincode::config::standard(),
        )
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!("decode v2 snapshot payload: {e}"))
        })?;
        (LiveBalanceSnapshot::from(old), consumed)
    } else if version == 3 {
        let (old, consumed) = bincode::serde::decode_from_slice::<LiveBalanceSnapshotV3, _>(
            payload,
            bincode::config::standard(),
        )
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!("decode v3 snapshot payload: {e}"))
        })?;
        (LiveBalanceSnapshot::from(old), consumed)
    } else if version == 4 {
        let (old, consumed) = bincode::serde::decode_from_slice::<LiveBalanceSnapshotV4, _>(
            payload,
            bincode::config::standard(),
        )
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!("decode v4 snapshot payload: {e}"))
        })?;
        (LiveBalanceSnapshot::from(old), consumed)
    } else if version == 5 {
        let (old, consumed) = bincode::serde::decode_from_slice::<LiveBalanceSnapshotV5, _>(
            payload,
            bincode::config::standard(),
        )
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!("decode v5 snapshot payload: {e}"))
        })?;
        (LiveBalanceSnapshot::from(old), consumed)
    } else {
        bincode::serde::decode_from_slice::<LiveBalanceSnapshot, _>(
            payload,
            bincode::config::standard(),
        )
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("decode snapshot payload: {e}")))?
    };
    if consumed != payload.len() {
        return Err(LiveBalanceServiceError::Snapshot(
            "snapshot bincode payload has trailing data".into(),
        ));
    }
    Ok((disk, version))
}

/// Archive `prior`'s Balance generation in `candidate` before a send or an inter-channel receive
/// replaces it. A close that falls back across that transition (its block never reached L1)
/// closes on this generation, which is then the start of every late claim; see
/// `LiveBalanceService::late_claim_start`.
pub(super) fn retain_prior_generation(
    candidate: &mut LiveBalanceSnapshot,
    prior: &LiveBalanceSnapshot,
) {
    candidate.retained_prior.push(RetainedPriorGeneration {
        balance_generation: prior.balance_generation,
        balance_proof: prior.balance_proof.clone(),
        full_private_state: prior.full_private_state.clone(),
    });
    if candidate.retained_prior.len() > MAX_RETAINED_PRIOR_GENERATIONS {
        let excess = candidate.retained_prior.len() - MAX_RETAINED_PRIOR_GENERATIONS;
        candidate.retained_prior.drain(..excess);
    }
}

pub(super) fn persist_snapshot(
    path: &Path,
    disk: &LiveBalanceSnapshot,
) -> Result<(), LiveBalanceServiceError> {
    let payload = bincode::serde::encode_to_vec(disk, bincode::config::standard())
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("encode snapshot: {e}")))?;
    let total_len = SNAPSHOT_HEADER_BYTES
        .checked_add(payload.len())
        .ok_or_else(|| LiveBalanceServiceError::Snapshot("snapshot size overflow".into()))?;
    if total_len as u64 > MAX_SNAPSHOT_BYTES {
        return Err(LiveBalanceServiceError::Snapshot(format!(
            "serialized snapshot size {total_len} exceeds {MAX_SNAPSHOT_BYTES}"
        )));
    }
    let mut encoded = Vec::with_capacity(total_len);
    encoded.extend_from_slice(SNAPSHOT_MAGIC);
    encoded.extend_from_slice(&LIVE_BALANCE_SNAPSHOT_VERSION.to_le_bytes());
    encoded.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    encoded.extend_from_slice(&keccak_hash::keccak(&payload).0);
    encoded.extend_from_slice(&payload);

    let parent = snapshot_parent(path);
    let file_name = path.file_name().ok_or_else(|| {
        LiveBalanceServiceError::InvalidRequest(format!(
            "snapshot path {} has no file name",
            path.display()
        ))
    })?;
    let tmp_path = parent.join(format!(
        ".{}.tmp.{}.{}.{}",
        file_name.to_string_lossy(),
        std::process::id(),
        disk.balance_generation,
        rand::random::<u64>()
    ));
    reject_symlink(&tmp_path, "snapshot temporary file")?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| {
            LiveBalanceServiceError::Snapshot(format!(
                "create temporary snapshot {}: {e}",
                tmp_path.display()
            ))
        })?;
    let result = (|| {
        file.write_all(&encoded)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        File::open(parent)?.sync_all()?;
        Ok::<(), std::io::Error>(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(LiveBalanceServiceError::Snapshot(format!(
            "atomically persist snapshot {}: {error}",
            path.display()
        )));
    }
    verify_private_mode(path, "snapshot")?;
    Ok(())
}

pub(super) fn verify_private_mode(path: &Path, label: &str) -> Result<(), LiveBalanceServiceError> {
    let mode = fs::metadata(path)
        .map_err(|e| LiveBalanceServiceError::Snapshot(format!("stat {label}: {e}")))?
        .permissions()
        .mode()
        & 0o777;
    if mode != 0o600 {
        return Err(LiveBalanceServiceError::Snapshot(format!(
            "{label} {} has mode {mode:o}; required 600",
            path.display()
        )));
    }
    Ok(())
}

pub(super) fn reject_symlink(path: &Path, label: &str) -> Result<(), LiveBalanceServiceError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(LiveBalanceServiceError::Snapshot(format!(
                "{label} {} must not be a symlink",
                path.display()
            )))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(LiveBalanceServiceError::Snapshot(format!(
            "inspect {label} {}: {error}",
            path.display()
        ))),
    }
}

pub(super) fn snapshot_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub(super) struct SnapshotLock {
    pub(super) file: File,
}

impl SnapshotLock {
    pub(super) fn acquire(snapshot_path: &Path) -> Result<Self, LiveBalanceServiceError> {
        let mut lock_name = snapshot_path.as_os_str().to_os_string();
        lock_name.push(".lock");
        let lock_path = PathBuf::from(lock_name);
        reject_symlink(&lock_path, "snapshot lock")?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| {
                LiveBalanceServiceError::Snapshot(format!(
                    "open snapshot lock {}: {e}",
                    lock_path.display()
                ))
            })?;
        verify_private_mode(&lock_path, "snapshot lock")?;
        // SAFETY: `file` owns this descriptor for the lifetime of SnapshotLock.
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result != 0 {
            return Err(LiveBalanceServiceError::Locked(format!(
                "{} ({})",
                lock_path.display(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { file })
    }
}

impl Drop for SnapshotLock {
    fn drop(&mut self) {
        // SAFETY: the descriptor remains valid until after this Drop implementation returns.
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}
