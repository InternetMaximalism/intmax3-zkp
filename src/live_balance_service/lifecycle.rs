//! Creating and opening the service, and its status and configuration reads.

use super::*;

impl LiveBalanceService {
    /// Create a fresh base account. This does not require channel registration: the intended
    /// launch sequence is L1 deposit -> balance receive -> deposit-backed signed genesis ->
    /// producer registration. The first receive binds the proof to that N-of-N signed snapshot.
    pub fn initialize(
        snapshot_path: impl AsRef<Path>,
        channel_id: ChannelId,
        salt: Salt,
    ) -> Result<Self, LiveBalanceServiceError> {
        Self::initialize_inner(snapshot_path.as_ref(), channel_id, salt, None)
    }

    /// Production initializer: generate both the private-account salt and the one-time deposit
    /// recipient salt from the operating system RNG. Only the derived recipient leaves this
    /// service; the salts are persisted under the snapshot's 0600/lock/checksum envelope.
    pub fn initialize_production(
        snapshot_path: impl AsRef<Path>,
        channel_id: ChannelId,
    ) -> Result<(Self, LiveBalanceInitialization), LiveBalanceServiceError> {
        let mut rng = rand::rngs::OsRng;
        let account_salt = Salt::rand(&mut rng);
        let deposit_salt = Salt::rand(&mut rng);
        let deposit_recipient = calculate_recipient_from_user_id(channel_id, deposit_salt);
        let service = Self::initialize_inner(
            snapshot_path.as_ref(),
            channel_id,
            account_salt,
            Some(deposit_salt),
        )?;
        Ok((
            service,
            LiveBalanceInitialization {
                channel_id,
                deposit_recipient,
            },
        ))
    }

    pub(super) fn initialize_inner(
        snapshot_path: &Path,
        channel_id: ChannelId,
        salt: Salt,
        pending_deposit_salt: Option<Salt>,
    ) -> Result<Self, LiveBalanceServiceError> {
        let snapshot_path = prepare_snapshot_path(snapshot_path)?;
        if snapshot_path.exists() {
            return Err(LiveBalanceServiceError::InvalidRequest(format!(
                "snapshot {} already exists; use open()",
                snapshot_path.display()
            )));
        }
        let snapshot_lock = SnapshotLock::acquire(&snapshot_path)?;
        let circuits = live_circuits();
        let proof = circuits
            .balance
            .prove_initial(channel_id, salt)
            .map_err(|e| LiveBalanceServiceError::Transition(format!("initial proof: {e}")))?;
        let disk = LiveBalanceSnapshot {
            channel_id,
            balance_generation: 0,
            balance_proof: proof.to_bytes(),
            full_private_state: FullPrivateState::new(salt),
            base_nonce: 0,
            channel_record: None,
            channel_members: None,
            signed_head: None,
            awaiting_channel_binding: false,
            pending_deposit_salt,
            applied: Vec::new(),
            terminal_close_funding: None,
            signed_head_exit_kit: None,
            retained_pre_receive: Vec::new(),
            retained_prior: Vec::new(),
            late_continuations: Vec::new(),
        };
        verify_snapshot_semantics(
            &disk,
            &circuits.spend,
            &circuits.balance,
            None,
            None,
            true,
            true,
        )?;
        persist_snapshot(&snapshot_path, &disk)?;
        Ok(Self {
            snapshot_path,
            _snapshot_lock: snapshot_lock,
            disk,
            circuits,
            poisoned: false,
        })
    }

    /// Recover a snapshot, verify its proof/private commitment/signed head, and reconcile its last
    /// producer checkpoint against the producer's independently replayed journal.
    pub fn open(
        snapshot_path: impl AsRef<Path>,
        producer: &BlockProducerService,
    ) -> Result<Self, LiveBalanceServiceError> {
        let snapshot_path = prepare_snapshot_path(snapshot_path.as_ref())?;
        if !snapshot_path.exists() {
            return Err(LiveBalanceServiceError::InvalidRequest(format!(
                "snapshot {} does not exist; use initialize()",
                snapshot_path.display()
            )));
        }
        verify_private_mode(&snapshot_path, "snapshot")?;
        let snapshot_lock = SnapshotLock::acquire(&snapshot_path)?;
        let (disk, source_version) = read_snapshot(&snapshot_path)?;
        let circuits = live_circuits();
        // Legacy snapshots are verified without trusting a missing v4 kit, then upgraded through
        // the same proof-generation and atomic persistence path as a newly accepted H. A native
        // v4 snapshot must already carry and verify its kit.
        if source_version <= LAST_KITLESS_SNAPSHOT_VERSION {
            verify_snapshot_semantics(
                &disk,
                &circuits.spend,
                &circuits.balance,
                Some(producer),
                None,
                false,
                true,
            )?;
        }
        let mut service = Self {
            snapshot_path,
            _snapshot_lock: snapshot_lock,
            disk,
            circuits,
            poisoned: false,
        };
        if source_version <= LAST_KITLESS_SNAPSHOT_VERSION {
            let mut candidate = service.disk.clone();
            service.install_signed_head_exit_kit(&mut candidate, producer)?;
            service.verify_candidate_semantics(&candidate, Some(producer))?;
            service.commit(candidate)?;
        } else {
            service.verify_candidate_semantics(&service.disk, Some(producer))?;
        }
        Ok(service)
    }

    pub fn status(&self) -> Result<LiveBalanceStatus, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        let proof = decode_balance_proof(&self.disk, &self.circuits.balance)?;
        let pis = balance_public_inputs(&proof, &self.circuits.balance)?;
        let last = self.disk.applied.last();
        Ok(LiveBalanceStatus {
            snapshot_version: LIVE_BALANCE_SNAPSHOT_VERSION,
            channel_id: self.disk.channel_id,
            balance_generation: self.disk.balance_generation,
            base_nonce: self.disk.base_nonce,
            private_commitment: pis.private_commitment,
            settled_tx_chain: pis.settled_tx_chain,
            proof_size: self.disk.balance_proof.len(),
            processed_producer_generation: last.map(|entry| entry.producer_receipt.generation),
            processed_producer_commitment: last
                .map(|entry| entry.producer_receipt.extended_state_commitment),
            signed_head_digest: self.disk.signed_head.as_ref().map(|state| state.digest),
            applied_transition_count: self.disk.applied.len(),
            awaiting_channel_binding: self.disk.awaiting_channel_binding,
        })
    }

    pub fn attestation(&self) -> Result<ChannelBalanceAttestation, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        Ok(ChannelBalanceAttestation {
            balance_proof: self.disk.balance_proof.clone(),
        })
    }

    pub fn base_nonce(&self) -> Result<u32, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        Ok(self.disk.base_nonce)
    }

    pub fn configured_deposit_recipient(&self) -> Result<Option<Bytes32>, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        Ok(self
            .disk
            .pending_deposit_salt
            .map(|salt| calculate_recipient_from_user_id(self.disk.channel_id, salt)))
    }

    /// Allocate and durably persist a fresh one-time deposit recipient for a later top-up. Only
    /// the derived public recipient is returned; its salt stays inside this service.
    pub fn prepare_deposit_recipient(&mut self) -> Result<Bytes32, LiveBalanceServiceError> {
        self.ensure_healthy()?;
        if self.disk.awaiting_channel_binding {
            return Err(LiveBalanceServiceError::InvalidRequest(
                "finish binding the current deposit before allocating another recipient".into(),
            ));
        }
        if let Some(recipient) = self.configured_deposit_recipient()? {
            return Ok(recipient);
        }
        let mut rng = rand::rngs::OsRng;
        let salt = Salt::rand(&mut rng);
        let recipient = calculate_recipient_from_user_id(self.disk.channel_id, salt);
        let mut candidate = self.disk.clone();
        candidate.pending_deposit_salt = Some(salt);
        self.commit(candidate)?;
        Ok(recipient)
    }
}
