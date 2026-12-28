//! The persisted CLI state and the types it is made of.

use super::*;

/// A reproducible balance witness for ONE (CLI member, LOCAL token position) pair, recorded by
/// `refresh` (multitoken §N × detail2 §B-3).
///
/// The legacy `ControlledMember::{balance_amount, balance_seed, has_witness}` triple only ever
/// described the GENESIS token (local position 0): the CLI members are funded at genesis in token
/// 0 and nowhere else. A non-genesis position is credited HOMOMORPHICALLY (an L1 deposit import,
/// or an incoming in-channel transfer), which leaves a ciphertext this process holds no encryption
/// witness for AND `pending_adds > 0`. Sending needs neither (the decrypted send,
/// `build_send_token_decrypted`, opens the position under the member's own key); `refresh` remains
/// the value-preserving maintenance operation, and this record is what makes the resulting witness
/// reconstructible on the NEXT process invocation without persisting unserializable key material.
///
/// SECURITY: `seed_hex` is 32 bytes drawn from the OS CSPRNG at refresh time, never derived from
/// channel state. Regev encryption randomness must never be reused across two different plaintexts
/// under one key, so each refresh draws its own seed; `has_witness` is cleared the moment the
/// position is spent, so a stale witness can never be handed to the E-1 prover.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct TokenWitness {
    /// LOCAL token position (index into the channel's signed `token_registry`).
    pub(crate) token_slot: u8,
    /// Plaintext value the recorded ciphertext encrypts (read back from the refresh proof's own
    /// decryption of the authenticated state — not from CLI bookkeeping).
    pub(crate) amount: u64,
    /// Hex of the 32-byte `StdRng` seed that reproduces the position's ciphertext + witness.
    pub(crate) seed_hex: String,
    /// False once the position has been spent (the recorded seed no longer matches state).
    pub(crate) has_witness: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ControlledMember {
    pub(crate) slot: u32,
    pub(crate) keygen_seed: u64,
    pub(crate) balance_amount: u64,
    pub(crate) balance_seed: u64,
    pub(crate) has_witness: bool,
    /// Per-LOCAL-token-position witnesses recorded by `refresh`. Absent in pre-multitoken state
    /// files (serde default = empty), which keeps every existing token-0 flow byte-identical.
    #[serde(default)]
    pub(crate) token_witnesses: Vec<TokenWitness>,
}

/// Schema version stamped into every `cli_state.json` this build writes.
///
/// SECURITY (deposit-import-threat-model.md §10.8 finding 2): the three replay ledgers below used
/// to be `#[serde(default)]`, so a state file that LACKED or differently-NAMED a ledger key
/// deserialized to an EMPTY ledger and every `contains()` refusal built on it silently passed.
/// That is not hypothetical — it already happened once when `applied_tx_hashes` was renamed to
/// `applied_tx_identities` and the old entries were dropped without a diagnostic. A security
/// ledger that resets itself in silence is worse than no ledger, because the operator believes it
/// is running. Bump this whenever the on-disk shape of a ledger changes.
pub(crate) const STATE_SCHEMA_VERSION: u32 = 6;

/// The replay-ledger keys `cli_state.json` MUST carry. SECURITY: `load_state` checks for these BY
/// NAME and fails LOUDLY on absence — the enumeration is deliberately in one auditable place. Add
/// a key here the moment a new ledger is added; RENAMING a key here without a
/// `STATE_SCHEMA_VERSION` bump is the exact mistake this list exists to make impossible to repeat.
pub(crate) const REQUIRED_LEDGER_KEYS: [&str; 6] = [
    "applied_tx_identities",
    "spent_tx_identities",
    "imported_deposits",
    "state_signing_ledger",
    "signer_exit_kit_receipt",
    "prepared_exit_kit_receipt",
];
pub(crate) const SETTLEMENT_BINDING_KEY: &str = "settlement_binding";
pub(crate) const STATE_SIGNING_LEDGER_KEY: &str = "state_signing_ledger";
pub(crate) const SIGNER_EXIT_KIT_RECEIPT_KEY: &str = "signer_exit_kit_receipt";
pub(crate) const PREPARED_EXIT_KIT_RECEIPT_KEY: &str = "prepared_exit_kit_receipt";
/// Path of the envelope the live balance service prepared for the exact successor a command is
/// about to sign (`--propose-exit-kit` emits the proposal; the API relays it and sets this).
pub(crate) const PREPARED_EXIT_KIT_ENV: &str = "INTMAX_PREPARED_EXIT_KIT";
pub(crate) const EXIT_KIT_PROPOSAL_FILE: &str = "exit_kit_proposal.json";
pub(crate) const PROPOSE_EXIT_KIT_FLAG: &str = "--propose-exit-kit";
pub(crate) const SIGNER_EXIT_KIT_RECEIPT_SCHEMA_VERSION: u32 = 1;
/// Path of the producer journal THIS signer replays to anchor an exit kit: the journal of its own
/// balance service, or a replica it obtained from the block producer. Signer configuration, never
/// a value taken from the party that proposes the transition (hunt-2 T1-4).
pub(crate) const SIGNER_PRODUCER_JOURNAL_ENV: &str = "INTMAX_SIGNER_PRODUCER_JOURNAL";
/// Storage slot of `IntmaxRollup._pendingChainsCheckpoints` in the current layout. Only a hint:
/// `CastExitKitL1View` proves the slot against the constructor's zero-pair checkpoint before it
/// trusts any read, and searches the neighbouring slots when the hint is wrong.
pub(crate) const PENDING_CHAINS_CHECKPOINTS_SLOT_HINT: u64 = 14;
pub(crate) const PENDING_CHAINS_CHECKPOINTS_SLOT_SEARCH: u64 = 64;
pub(crate) const SIGNER_EXIT_KIT_ARCHIVE_DIR: &str = ".signer-exit-kits";

/// One crash-safe anti-equivocation decision. The map key repeats the first three fields in a
/// canonical printable form so malformed/renamed state cannot alias two signing decisions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StateSigningLedgerEntry {
    pub(crate) channel_id: ChannelId,
    pub(crate) predecessor_digest: Bytes32,
    pub(crate) member_slot: u32,
    pub(crate) successor_digest: Bytes32,
    pub(crate) purpose: StateSigningPurpose,
    pub(crate) plan_digest: Option<Bytes32>,
    pub(crate) signature: MemberSignature,
}

/// Durable, sticky record that this channel has an L1 settlement manager, and of the participant
/// snapshot deployed into it (a prefix every later participant list must keep: delegates join
/// after deployment, appended, never removed; the sig-cluster never changes). It lives in the
/// crash-safe private state rather than `settlement.json`: deleting a convenience address file or
/// starting the CLI from another directory cannot make a deployed channel deployable again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SettlementBinding {
    pub(crate) status: SettlementBindingStatus,
    pub(crate) channel_id: u32,
    pub(crate) snapshot_state_digest: Bytes32,
    pub(crate) participant_root: Bytes32,
    pub(crate) participant_count: u32,
    pub(crate) rollup: String,
    pub(crate) verifier: Option<String>,
    pub(crate) manager: Option<String>,
    /// Immutable atomic terminal-funding gateway bound by the Manager constructor.
    #[serde(default)]
    pub(crate) materializer: Option<String>,
    /// Production-only crash-recovery identity.  This is persisted in the PREPARED write before
    /// `forge --broadcast` starts.  A missing value on a PREPARED real-chain binding is not
    /// interpreted as permission to start over: it is a legacy/incomplete deployment that needs
    /// operator recovery.
    #[serde(default)]
    pub(crate) deployment: Option<SettlementDeploymentIntent>,
    /// The canonical durable head at which every production deployment readback was pinned.
    /// Devnet bindings leave this empty; a real-chain binding may become ACTIVE only with one.
    #[serde(default)]
    pub(crate) activation_checkpoint: Option<intmax3_zkp::l1_finality::L1FinalizedCheckpoint>,
    /// Production-only deployed runtime identity, measured at the canonical activation block and
    /// rechecked at every later durable head before a fund-moving command may proceed. Legacy
    /// production bindings without this field fail closed; devnet mock bindings leave it empty.
    #[serde(default)]
    pub(crate) runtime_code_hashes: Option<SettlementRuntimeCodeHashes>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SettlementRuntimeCodeHashes {
    pub(crate) rollup: Bytes32,
    pub(crate) verifier: Bytes32,
    pub(crate) manager: Bytes32,
    #[serde(default)]
    pub(crate) materializer: Bytes32,
}

/// Everything needed to prove that a Foundry `run-latest.json` belongs to this exact settlement
/// attempt.  In particular, `start_nonce` makes an old run for the same channel distinguishable
/// from this one, while `plan_digest` commits the live registration, script and VK fixtures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SettlementDeploymentIntent {
    pub(crate) late_incoming_verifier: String,
    /// The late-deposit adapter (post-close refund of a deposit no signed state imported), the
    /// materializer's 4th constructor argument since 2026-11-10. Defaulted so an intent persisted
    /// before the field still parses; `settlement_deploy_mode_for_intent` then refuses to resume
    /// it.
    #[serde(default)]
    pub(crate) late_deposit_verifier: String,
    /// A sibling channel's registered manager whose close-funding materializer this deployment
    /// reuses (the rollup installs exactly one). Empty for the rollup's first settlement stack.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) existing_settlement_manager: String,
    pub(crate) chain_id: u64,
    pub(crate) broadcaster: String,
    pub(crate) start_nonce: u64,
    pub(crate) start_block: u64,
    pub(crate) broadcast_artifact_path: String,
    pub(crate) plan_digest: Bytes32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SettlementBindingStatus {
    Prepared,
    Active,
}

/// Always serialize the CURRENT schema version, whatever the in-memory value says, so no write can
/// ever stamp a file with an older schema than it actually has.
pub(crate) fn serialize_current_schema_version<S: serde::Serializer>(
    _v: &u32,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.serialize_u32(STATE_SCHEMA_VERSION)
}

// SECURITY (`deny_unknown_fields`): an unrecognised key is a hard error rather than a silent drop.
// Combined with the ABSENCE of `#[serde(default)]` on the ledgers below, this makes the on-disk
// key set an EXACT match of the struct in both directions: a renamed ledger fails as BOTH a
// missing field and an unknown one, so a rename can never again quietly reset a ledger to empty.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CliState {
    /// On-disk schema version. This is the ONE retained `#[serde(default)]` in this struct, and it
    /// is justified: every state file in existence pre-dates the field, so requiring it would
    /// refuse to load live channels (e.g. `wallet-live-work/ch7`). Defaulting to `0` is SAFE here
    /// — unlike a defaulted ledger — because it makes no security claim by itself: `load_state`
    /// still verifies every ledger key is PRESENT, and it ANNOUNCES the pre-versioning file on
    /// stderr rather than accepting it silently. A version NEWER than this build is refused.
    #[serde(default, serialize_with = "serialize_current_schema_version")]
    pub(crate) state_schema_version: u32,
    pub(crate) controlled: Vec<ControlledMember>,
    pub(crate) snapshot: ChannelSnapshot,
    /// Conservative, host-verified bounds keyed by the exact state digest. Missing legacy bounds
    /// mean UNKNOWN, never zero: bootstrap can only use owned decryptions or the channel fund.
    /// Keep the current head and at most its two proposal steps; no per-payment history growth.
    #[serde(default)]
    pub(crate) credit_safety_bounds: BTreeMap<String, ChannelCreditBounds>,
    /// Availability index only; legacy absence never authorizes signing a stale request.
    #[serde(default)]
    pub(crate) accepted_send_receipts: BTreeMap<String, Bytes32>,
    /// Capacity reserved BEFORE an L1 deposit is signed. An unrelated credit cannot consume this
    /// room while the deposit is waiting for finality/import. Legacy files predate reservations.
    #[serde(default)]
    pub(crate) deposit_capacity_reservations: BTreeMap<String, DepositCapacityReservation>,
    /// No serde default: absence is a schema/migration event, never an implicit "not frozen".
    /// `load_state` names the missing key and `migrate-state` may add null only while no local
    /// settlement record exists.  Once Some, no command clears it.
    pub(crate) settlement_binding: Option<SettlementBinding>,
    /// No serde default: a legacy file must explicitly migrate to `null`, after which every
    /// H2=0 signature path still fails closed until `install-exit-kit` verifies and archives an
    /// exact public artifact. Merely matching the three composition fields is not a receipt.
    pub(crate) signer_exit_kit_receipt: Option<SignerExitKitReceipt>,
    /// Process-local verification cache. This is deliberately never serialized: every new CLI
    /// invocation re-hashes the archive and cryptographically verifies its Balance/backing proofs
    /// once before the first signature is released.
    #[serde(skip)]
    pub(crate) signer_exit_kit_receipt_verified: bool,
    /// No serde default: the pre-sign exit kit of the ONE asset/composition-moving successor
    /// currently being co-signed. Absent in a legacy file is a migration event.
    pub(crate) prepared_exit_kit_receipt: Option<PreparedExitKitReceipt>,
    #[serde(skip)]
    pub(crate) prepared_exit_kit_receipt_verified: bool,
    /// Process-local, never serialized: digests of the inter-channel CREDIT successors whose
    /// SOURCE evidence this process verified (`admit_credit_source`, hunt-2 T1-5). The signing
    /// primitive refuses a credit that is not in this set, so no caller can sign a credit for a
    /// source it did not check, and a restart never inherits yesterday's admission.
    #[serde(skip)]
    pub(crate) admitted_credit_sources: HashSet<Bytes32>,
    /// REPLAY LEDGER (inter-channel invariant 6): the set of inter-channel REPLAY IDENTITIES
    /// (`InterChannelTx::replay_identity()` — the token-FREE fold over
    /// `(source, dest, tx_tree_root, tx_leaf)`) already CREDITED into THIS channel (the
    /// DESTINATION / B side). A credit is applied at most once; a descriptor whose identity is
    /// already present is REFUSED (fail-closed). Persisted in `cli_state.json` so the ledger
    /// survives across CLI invocations (each channel runs as its own process).
    ///
    /// SECURITY (TM-16 obligation 1, MATERIAL): the ledger keys on the token-FREE identity,
    /// NEVER on the token-bearing `tx_hash`. Since TM-16 the `tx_hash` commits the descriptor's
    /// base `token_index` (ids limb 5), so a malicious sender could prove E-2 twice (token X and
    /// token Y) over the SAME deltas and present two IMI2-signed descriptors with DIFFERENT
    /// tx_hashes — a tx_hash-keyed set would credit the same debit twice across two tokens. The
    /// identity strips the token limb, so the second variant is refused as a replay.
    ///
    /// SECURITY (NO `#[serde(default)]` — §10.8 finding 2): this field used to carry one, and the
    /// TM-16 rename from `applied_tx_hashes` therefore DROPPED every pre-rename entry in silence.
    /// A state file that does not name this key is now a LOUD `load_state` failure with a
    /// migration instruction; see `REQUIRED_LEDGER_KEYS` and `migrate-state`.
    ///
    /// Stored as a `HashSet` (Phase 5a review MINOR): membership checks are O(1) instead of a
    /// linear scan over an unbounded Vec; the ledger only ever grows for the channel's lifetime
    /// (pruned implicitly by the channel close — a closed channel's state dir is retired). JSON
    /// serialization stays an array (element order is not meaningful and not relied upon).
    pub(crate) applied_tx_identities: HashSet<Bytes32>,
    /// SPENT LEDGER (A side): the set of inter-channel REPLAY IDENTITIES already DEBITED out of
    /// THIS channel as the SOURCE. A debit is applied at most once; if the identity is already
    /// present the combined `cosign-inter-transfer` REFUSES (fail-closed). This is the A-side
    /// counterpart to `applied_tx_identities` — together they make a transfer atomic AND
    /// single-use on both ends. Same TM-16 token-free keying as `applied_tx_identities` (the
    /// A-side leg of the cross-token double-debit defense). Same `HashSet` rationale as
    /// `applied_tx_identities`, and the same NO-`#[serde(default)]` rule for the same reason.
    pub(crate) spent_tx_identities: HashSet<Bytes32>,
    /// CONSUMED-DEPOSIT LEDGER (L1 import replay protection — deposit-import-threat-model.md §4):
    /// the set of L1 deposits already CREDITED into this channel, keyed on the canonical deposit
    /// identity `"{chain_id}:{rollup_lowercase}:{deposit_index}"`.
    ///
    /// SECURITY (why this must exist): the channel layer has NO nullifier SET.
    /// `ChannelState.shared_native_nullifier_root` is a keccak hash CHAIN, and
    /// `build_l1_deposit_import` only FOLDS the deposit nullifier into it. The native gate
    /// (`L1DepositImportUpdateWitness::verify`) requires just `require_chain_push` +
    /// `ensure_different_root` — and because the fold is prev-bound, replaying the SAME nullifier
    /// always produces a DIFFERENT root, so `ensure_different_root` passes on a replay by
    /// construction. The co-signer gate `verify_l1_deposit_import_transition` is rebuild-equality
    /// only and does no freshness checking. Nothing else refuses a second import of one deposit.
    ///
    /// Keyed on `deposit_index` (the contract's own monotone `depositCount`) and NOT on the tx
    /// hash, because ONE transaction can emit several `Deposited` logs — a tx-hash key would
    /// under-count. `chain_id` + `rollup` scope the index to the contract that issued it.
    ///
    /// RESIDUAL RISK (documented, not fixed here — same standing as the inter-channel ledgers
    /// above): this is LOCAL CLI state, not a cryptographic enforcement. Deleting
    /// `cli_state.json`, or running a second CLI with a fresh state dir, defeats it. The
    /// protocol-level fix (a real indexed nullifier set checked in-circuit) is a design change
    /// beyond this vulnerability. What this ledger DOES guarantee is that a replay is no longer
    /// reachable by an unauthenticated remote caller through any relay/api endpoint.
    ///
    /// SECURITY (NO `#[serde(default)]`): this ledger is also the only backstop that would catch a
    /// re-import of the channel's own backing deposit if the backing-deposit guard were disarmed
    /// (§10.4 Finding B). Both defences used to fail silently and independently; neither does now.
    pub(crate) imported_deposits: HashSet<String>,
    /// CRASH-SAFE ANTI-EQUIVOCATION LEDGER. A locally controlled member may authorize at most one
    /// successor for a `(channel_id, predecessor_digest, member_slot)` key. The exact serialized
    /// Falcon signature is retained so a retry of the same successor returns byte-identical bytes;
    /// a sibling successor is refused before a fresh signature is produced. Terminal close-funding
    /// entries are permanent global reservations: after the first one, no non-identical state may
    /// ever be signed, and there is deliberately no timestamp, TTL, release or delete command.
    ///
    /// No serde default: losing this field would silently erase every prior signing decision.
    pub(crate) state_signing_ledger: BTreeMap<String, StateSigningLedgerEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DepositCapacityReservation {
    pub(crate) token_index: u32,
    pub(crate) amount: u64,
    pub(crate) recipient_slots: Vec<u32>,
    /// Exact one-time address from the trusted local live service, pinned before L1 signing.
    /// Never taken from a public import request. Legacy reservations keep the backing address.
    #[serde(default)]
    pub(crate) deposit_recipient: Option<Bytes32>,
    pub(crate) tx_hash: Option<Bytes32>,
    /// A completed receipt remains an idempotency tombstone but no longer reserves capacity.
    pub(crate) completed: bool,
}
