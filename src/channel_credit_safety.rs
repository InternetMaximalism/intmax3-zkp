//! Private, host-side range evidence for channel balance credits.
//!
//! Call this module **after** authenticating the complete transition against the trusted
//! predecessor, registered keys, and E1/E2/refresh proof. It does not verify a transition, a
//! ciphertext, a signature, an opening, or channel backing. In particular, the token-wise
//! conservation invariant (nonnegative balances whose sum is at most the token fund) must
//! already hold inductively — and it holds ONLY because every co-signer gate admits the
//! DECRYPTED proof purposes alone (`ChannelTxDecrypted` / `ChannelUpdateDecrypted`, whose AIR
//! binds the sender's secret key to its registered public key:
//! `state_update_verifier::verify_decrypted_transfer_proof`). The retired witnessed purposes
//! let a degenerate registered key open an empty position to any amount (2026-10-15 review),
//! which would break the invariant this module's bounds presuppose. These checks add no proof,
//! public input, or circuit constraint.
//!
//! `Some(b)` means the signer has established `plaintext <= b <= u64::MAX`; `None` means
//! unknown, NOT zero. This is private signer state, not a peer-supplied attestation: binding it
//! to a state digest prevents accidental reuse, not malicious editing of the bounds themselves.
//! Keep it in the same rollback-protected private store as the signing ledger, and persist the
//! returned successor bounds atomically with the successor. Never publish it in a snapshot:
//! bounds learned by own-key decryption can reveal that signer's exact balance.
//!
//! Owned plaintext maps must contain successful decryption results for the exact state's
//! ciphertext under its registered recipient key. A supplied number or a refresh proof is not
//! a substitute: the refresh AIR bounds its hidden plaintext to u64, but a bound recorded here
//! is one this signer established itself.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    common::channel::{ChannelId, ChannelState},
    constants::{MAX_CHANNEL_MEMBERS, MAX_CHANNEL_TOKENS},
    ethereum_types::{bytes32::Bytes32, u32limb_trait::U32LimbTrait, u256::U256},
};

pub const CREDIT_BOUNDS_SCHEMA_VERSION: u32 = 1;

/// `(participant slot, local token slot) -> successfully decrypted/verified opening`.
/// Neither slot numbers nor values in this map may be trusted from a request body.
pub type OwnedPlaintexts = BTreeMap<(usize, usize), u64>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChannelCreditBounds {
    pub schema_version: u32,
    pub channel_id: ChannelId,
    pub state_digest: Bytes32,
    pub upper_bounds: Vec<[Option<u64>; MAX_CHANNEL_TOKENS]>,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum CreditSafetyError {
    #[error("unsupported channel-credit bounds schema {0}")]
    UnsupportedSchema(u32),
    #[error("channel-credit bounds do not belong to the authenticated state")]
    StateMismatch,
    #[error("invalid channel-credit state/bounds layout: {0}")]
    InvalidLayout(&'static str),
    #[error("channel-credit successor is not a direct child of the authenticated predecessor")]
    SuccessorMismatch,
    #[error("channel-credit token registry was removed or remapped")]
    RegistryChanged,
    #[error("channel-credit cell ({slot}, {token_slot}) is not active")]
    InactiveCell { slot: usize, token_slot: usize },
    #[error(
        "new balance at ({slot}, {token_slot}) is not admissible to the existing withdrawal claim; rebuild/refresh before signing"
    )]
    UnclaimableCiphertext { slot: usize, token_slot: usize },
    #[error(
        "decrypted balance conflicts with authenticated range evidence at ({slot}, {token_slot})"
    )]
    InconsistentPlaintext { slot: usize, token_slot: usize },
    #[error(
        "recipient range evidence required before signing credit to ({slot}, {token_slot}); retain the current head and obtain recipient evidence or reduce/restructure the credit"
    )]
    RangeEvidenceRequired { slot: usize, token_slot: usize },
    #[error(
        "initial cell ({slot}, {token_slot}) is not the canonical zero ciphertext and this signer cannot open it; a genesis or joined slot must start from an exactly known balance"
    )]
    InitialCellNotCanonical { slot: usize, token_slot: usize },
    #[error(
        "a genesis must start from the empty settled-tx accumulator: any leaf in it (an IMUI entry) is claimable from the escrow after close"
    )]
    GenesisAccumulatorNotEmpty,
}

impl CreditSafetyError {
    /// The specific credit can be retried with better evidence; no state should be committed.
    pub fn is_recoverable_range_error(&self) -> bool {
        matches!(self, Self::RangeEvidenceRequired { .. })
    }
}

impl ChannelCreditBounds {
    /// Safely bootstrap an authenticated snapshot without assuming its hidden balances are
    /// known. A token fund fitting u64 bounds each individual balance by conservation; otherwise
    /// only owned, successfully decrypted cells become known. Inactive cells are canonical zero
    /// by the caller's preceding state validation. Unknown, unchanged active cells do not prevent
    /// a future unrelated transition.
    pub fn bootstrap(
        state: &ChannelState,
        owned: &OwnedPlaintexts,
    ) -> Result<Self, CreditSafetyError> {
        let (active, tokens) = checked_layout(state)?;
        validate_plaintext_cells(owned, active, tokens)?;
        let mut result = Self {
            schema_version: CREDIT_BOUNDS_SCHEMA_VERSION,
            channel_id: state.channel_id,
            state_digest: state.digest,
            upper_bounds: vec![[Some(0); MAX_CHANNEL_TOKENS]; active],
        };
        for slot in 0..active {
            for token_slot in 0..tokens {
                let fund_bound = as_u64(state.channel_fund.amounts[token_slot]);
                result.upper_bounds[slot][token_slot] = with_owned_plaintext(
                    fund_bound,
                    owned.get(&(slot, token_slot)).copied(),
                    slot,
                    token_slot,
                )?;
            }
        }
        Ok(result)
    }

    /// Initializer for openings the caller has already independently verified. This is
    /// deliberately not an "accept claimed balances" constructor. Partial maps are allowed:
    /// other active cells remain unknown unless the token fund supplies a safe bound. A state
    /// with no authenticated predecessor (a genesis) uses [`Self::opening`] instead.
    pub fn from_known_openings(
        state: &ChannelState,
        verified_openings: &OwnedPlaintexts,
    ) -> Result<Self, CreditSafetyError> {
        Self::bootstrap(state, verified_openings)
    }

    /// Bounds of a state that has no authenticated predecessor (a genesis): EVERY active cell
    /// must have an exact opening in `verified_openings` — the canonical zero ciphertext, or a
    /// decryption under a key the caller holds.
    ///
    /// SECURITY: nothing proves a genesis cell. The token-fund bound [`Self::bootstrap`] falls
    /// back on presupposes conservation, which holds for a genesis only if every cell is what
    /// its builder says. A cell nobody opened could hold a plaintext at or above 2^64, which no
    /// decrypted send can spend and no withdrawal claim can open, and it would make the pooled
    /// bounds of every later transition wrong.
    pub fn opening(
        state: &ChannelState,
        verified_openings: &OwnedPlaintexts,
    ) -> Result<Self, CreditSafetyError> {
        let (active, tokens) = checked_layout(state)?;
        // SECURITY: a genesis has no incoming transfer. Every leaf of its settled-tx accumulator
        // survives into the closed head, and an IMUI leaf there is paid from the escrow by a
        // post-close claim, so a genesis starts from the empty tree. Checked here so that every
        // genesis signer (CLI and browser) refuses a seeded root.
        if state.balance_state.settled_tx_accumulator_root
            != crate::wallet_core::empty_settled_tx_accumulator_root()
        {
            return Err(CreditSafetyError::GenesisAccumulatorNotEmpty);
        }
        for slot in 0..active {
            for token_slot in 0..tokens {
                if !verified_openings.contains_key(&(slot, token_slot)) {
                    return Err(CreditSafetyError::InitialCellNotCanonical { slot, token_slot });
                }
            }
        }
        Self::bootstrap(state, verified_openings)
    }

    /// Cheap store/context validation; the caller already verified the state's actual digest.
    pub fn validate_for(&self, state: &ChannelState) -> Result<(), CreditSafetyError> {
        let (active, tokens) = checked_layout(state)?;
        if self.schema_version != CREDIT_BOUNDS_SCHEMA_VERSION {
            return Err(CreditSafetyError::UnsupportedSchema(self.schema_version));
        }
        if self.channel_id != state.channel_id || self.state_digest != state.digest {
            return Err(CreditSafetyError::StateMismatch);
        }
        // One bounds row per ACTIVE slot (padding slots hold nothing and are never stored).
        if self.upper_bounds.len() != active {
            return Err(CreditSafetyError::InvalidLayout("bounds row count"));
        }
        for row in self.upper_bounds.iter() {
            for (token_slot, &bound) in row.iter().enumerate() {
                if token_slot >= tokens && bound != Some(0) {
                    return Err(CreditSafetyError::InvalidLayout(
                        "nonzero/unknown padding bound",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Certify every changed active ciphertext cell before releasing any successor signature.
    ///
    /// For each token let C contain all changed cells. Authenticated conservation and unchanged
    /// keys/ciphertexts outside C imply
    ///
    /// `sum(next[C]) <= sum(prev[C]) + positive(fund delta) + positive(unallocated decrease)`.
    ///
    /// Nonnegativity therefore bounds EACH next cell by that same sum. The unallocated term is
    /// necessary for the second half of an import: the first half grew fund + unallocated while
    /// leaving balances unchanged, and the bundle now moves unallocated value into one cell.
    /// Unallocated is currently a cross-token scalar, so giving its complete decrease to every
    /// changed token is a conservative overestimate, never a cross-token fund transfer.
    ///
    /// We intersect that bound with the post-token fund bound and owned exact decryption. This
    /// avoids a global channel-fund cap. The pooled bound is intentionally conservative: where
    /// it is too loose, only an affected unknown cell is refused, without mutating this object.
    /// No bound is learned from the honesty of a remote proof-generation helper.
    pub fn advance_authenticated(
        &self,
        prev: &ChannelState,
        next: &ChannelState,
        owned_next: &OwnedPlaintexts,
    ) -> Result<Self, CreditSafetyError> {
        self.validate_for(prev)?;
        let (next_active, next_tokens) = checked_layout(next)?;
        validate_plaintext_cells(owned_next, next_active, next_tokens)?;
        // hunt-2 T1-7: a child names its parent's deployment. A successor that re-points the
        // channel at another Rollup or chain is not a child of the authenticated predecessor.
        if next.channel_id != prev.channel_id
            || next.prev_digest != prev.digest
            || next.deployment != prev.deployment
        {
            return Err(CreditSafetyError::SuccessorMismatch);
        }
        let prev_tokens = prev.balance_state.token_count as usize;
        if next_tokens < prev_tokens
            || next.balance_state.token_registry[..prev_tokens]
                != prev.balance_state.token_registry[..prev_tokens]
        {
            return Err(CreditSafetyError::RegistryChanged);
        }

        // Compute differences without adding U256 values: even a full-width fund cannot make
        // this preflight overflow. None is an unknown/>u64 bound, not wrapping arithmetic.
        let allocation = positive_difference_bound(
            prev.unallocated_confirmed_incoming,
            next.unallocated_confirmed_incoming,
        );
        // SECURITY: a slot the predecessor did not hold (a delegate join) holds nothing, and
        // no proof accompanies its row. It must open at exactly the canonical zero ciphertext
        // with no credit on it: any other ciphertext there is a hidden balance nothing bounds
        // (the pooled bound below would call it zero), and one at or above 2^64 could never be
        // spent by a decrypted send or opened by a withdrawal claim.
        let zero = crate::common::balance_state::zero_ciphertext();
        for slot in prev.balance_state.enc_balances.len()..next_active {
            let pending = next
                .balance_state
                .pending_adds
                .get(slot)
                .ok_or(CreditSafetyError::InvalidLayout("pending_adds row count"))?;
            for token_slot in 0..next_tokens {
                if &next.balance_state.enc_balances[slot][token_slot] != zero
                    || pending[token_slot] != 0
                {
                    return Err(CreditSafetyError::InitialCellNotCanonical { slot, token_slot });
                }
            }
        }

        let mut pools = [Some(0); MAX_CHANNEL_TOKENS];
        let mut changed = vec![[false; MAX_CHANNEL_TOKENS]; next_active];
        for (token_slot, pool) in pools.iter_mut().enumerate().take(next_tokens) {
            *pool = add_bounds(
                positive_difference_bound(
                    next.channel_fund.amounts[token_slot],
                    prev.channel_fund.amounts[token_slot],
                ),
                allocation,
            );
            for (slot, row) in changed.iter_mut().enumerate() {
                // Including the key digest makes an unchanged ciphertext under a new key a
                // changed cell too. Legitimate zero-opening joins must have been authenticated
                // by their dedicated caller before reaching this module.
                // A slot the predecessor did not hold (a join) is a changed cell; its prior
                // bound is the canonical zero opening.
                row[token_slot] = prev
                    .balance_state
                    .enc_balances
                    .get(slot)
                    .map(|r| &r[token_slot])
                    != Some(&next.balance_state.enc_balances[slot][token_slot])
                    || prev.balance_state.regev_pk_digests.get(slot)
                        != Some(&next.balance_state.regev_pk_digests[slot]);
                if row[token_slot] {
                    *pool = add_bounds(
                        *pool,
                        self.upper_bounds
                            .get(slot)
                            .map_or(Some(0), |r| r[token_slot]),
                    );
                }
            }
        }

        let mut result = Self {
            schema_version: CREDIT_BOUNDS_SCHEMA_VERSION,
            channel_id: next.channel_id,
            state_digest: next.digest,
            upper_bounds: vec![[Some(0); MAX_CHANNEL_TOKENS]; next_active],
        };
        for (slot, row) in changed.iter().enumerate() {
            for (token_slot, &is_changed) in row.iter().enumerate().take(next_tokens) {
                if is_changed {
                    next.balance_state.enc_balances[slot][token_slot]
                        .validate_balance_exit_shape()
                        .map_err(|_| CreditSafetyError::UnclaimableCiphertext {
                            slot,
                            token_slot,
                        })?;
                }
                let carried = if is_changed {
                    pools[token_slot]
                } else {
                    self.upper_bounds
                        .get(slot)
                        .map_or(Some(0), |r| r[token_slot])
                };
                let known = tighter_bound(carried, as_u64(next.channel_fund.amounts[token_slot]));
                let bound = with_owned_plaintext(
                    known,
                    owned_next.get(&(slot, token_slot)).copied(),
                    slot,
                    token_slot,
                )?;
                if is_changed && bound.is_none() {
                    return Err(CreditSafetyError::RangeEvidenceRequired { slot, token_slot });
                }
                result.upper_bounds[slot][token_slot] = bound;
            }
        }
        Ok(result)
    }

    /// Pre-spend check for a PUBLIC external credit (L1 deposit / inbound inter-channel amount).
    /// The post-fund upper bound is `current token fund + amount`; this is not an authorization
    /// to import, and does not replace the post-transition check above. `owned_before`, if any,
    /// must be locally decrypted at this exact state, never taken from the deposit request.
    pub fn can_credit(
        &self,
        state: &ChannelState,
        slot: usize,
        token_slot: usize,
        amount: u64,
        owned_before: Option<u64>,
    ) -> Result<(), CreditSafetyError> {
        self.validate_for(state)?;
        let (active, tokens) = checked_layout(state)?;
        if slot >= active || token_slot >= tokens {
            return Err(CreditSafetyError::InactiveCell { slot, token_slot });
        }
        let fund_before = as_u64(state.channel_fund.amounts[token_slot]);
        let before = with_owned_plaintext(
            tighter_bound(self.upper_bounds[slot][token_slot], fund_before),
            owned_before,
            slot,
            token_slot,
        )?;
        let after = tighter_bound(
            add_bounds(before, Some(amount)),
            add_bounds(fund_before, Some(amount)),
        );
        if after.is_none() {
            return Err(CreditSafetyError::RangeEvidenceRequired { slot, token_slot });
        }
        Ok(())
    }
}

fn checked_layout(state: &ChannelState) -> Result<(usize, usize), CreditSafetyError> {
    let balance = &state.balance_state;
    let active = balance.member_count as usize + balance.delegate_count as usize;
    let tokens = balance.token_count as usize;
    if balance.channel_id != state.channel_id || state.channel_fund.channel_id != state.channel_id {
        return Err(CreditSafetyError::InvalidLayout("channel identifiers"));
    }
    if active > MAX_CHANNEL_MEMBERS || active == 0 || tokens == 0 || tokens > MAX_CHANNEL_TOKENS {
        return Err(CreditSafetyError::InvalidLayout(
            "active participant/token count",
        ));
    }
    if balance.enc_balances.len() != active {
        return Err(CreditSafetyError::InvalidLayout("ciphertext row count"));
    }
    Ok((active, tokens))
}

fn validate_plaintext_cells(
    values: &OwnedPlaintexts,
    active: usize,
    tokens: usize,
) -> Result<(), CreditSafetyError> {
    for &(slot, token_slot) in values.keys() {
        if slot >= active || token_slot >= tokens {
            return Err(CreditSafetyError::InactiveCell { slot, token_slot });
        }
    }
    Ok(())
}

fn as_u64(value: U256) -> Option<u64> {
    let limbs = value.to_u32_vec();
    if limbs[..6].iter().any(|&limb| limb != 0) {
        return None;
    }
    Some((u64::from(limbs[6]) << 32) | u64::from(limbs[7]))
}

/// `max(a-b, 0)`, represented only if <= u64::MAX.
fn positive_difference_bound(a: U256, b: U256) -> Option<u64> {
    if a > b { as_u64(a - b) } else { Some(0) }
}

fn add_bounds(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    a?.checked_add(b?)
}

fn tighter_bound(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(bound), None) | (None, Some(bound)) => Some(bound),
        (None, None) => None,
    }
}

fn with_owned_plaintext(
    bound: Option<u64>,
    owned: Option<u64>,
    slot: usize,
    token_slot: usize,
) -> Result<Option<u64>, CreditSafetyError> {
    if let Some(value) = owned {
        if bound.is_some_and(|upper| value > upper) {
            return Err(CreditSafetyError::InconsistentPlaintext { slot, token_slot });
        }
        return Ok(Some(value));
    }
    Ok(bound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        common::{balance_state::BalanceState, channel::ChannelFund},
        ethereum_types::address::Address,
    };

    // These are pure accounting tests. Ciphertexts are opaque equality labels, deliberately
    // not cryptographic fixtures; no proof, encryption, signature, or transaction is generated.
    fn state(fund: U256) -> ChannelState {
        let channel_id = ChannelId::new(7).unwrap();
        ChannelState {
            channel_id,
            epoch: 0,
            small_block_number: 0,
            close_freeze_nonce: 0,
            channel_fund: ChannelFund {
                channel_id,
                amounts: ChannelFund::single_token_amounts(fund),
                intmax_state_root: Bytes32::default(),
            },
            balance_state: BalanceState {
                channel_id,
                member_count: 2,
                delegate_count: 1,
                enc_balances: vec![
                    std::array::from_fn(|_| {
                        crate::common::balance_state::zero_ciphertext().clone()
                    });
                    3
                ],
                regev_pk_digests: vec![Bytes32::default(); 3],
                recipients: vec![Address::default(); 3],
                settled_tx_chain: Bytes32::default(),
                settled_tx_accumulator_root: Bytes32::default(),
                state_version: 0,
                pending_adds: vec![[0; MAX_CHANNEL_TOKENS]; 3],
                token_registry: [0; MAX_CHANNEL_TOKENS],
                token_count: 1,
            },
            h2_tag: Bytes32::default(),
            shared_native_nullifier_root: Bytes32::default(),
            unallocated_confirmed_incoming: U256::from(0u64),
            prev_digest: Bytes32::default(),
            deployment: crate::common::channel::devnet_deployment(),
            digest: U256::from(1u64).into(),
            member_signatures: vec![],
        }
    }

    fn child(prev: &ChannelState, cells: &[(usize, usize)]) -> ChannelState {
        let mut next = prev.clone();
        next.prev_digest = prev.digest;
        next.digest = (U256::from(prev.digest) + U256::from(1u64)).into();
        next.epoch += 1;
        next.balance_state.state_version += 1;
        for &(slot, token) in cells {
            next.balance_state.enc_balances[slot][token].c1[0] += 1;
        }
        next
    }

    fn wide_fund() -> U256 {
        U256::from(u64::MAX) + U256::from(100u64)
    }

    /// hunt-2 T1-7: a successor that names another deployment (or none) is not a child of the
    /// authenticated predecessor, whatever its `prev_digest` says.
    #[test]
    fn a_successor_of_another_deployment_is_not_a_child() {
        let prev = state(U256::from(100u64));
        let bounds = ChannelCreditBounds::bootstrap(&prev, &OwnedPlaintexts::new()).unwrap();
        let honest = child(&prev, &[(0, 0), (2, 0)]);
        assert_eq!(honest.deployment, prev.deployment);
        bounds
            .advance_authenticated(&prev, &honest, &OwnedPlaintexts::new())
            .expect("a child of the same deployment advances");
        for word in [
            crate::common::channel::deployment_digest(1, Address::default()),
            Bytes32::default(),
        ] {
            let mut foreign = honest.clone();
            foreign.deployment = word;
            assert_ne!(foreign.deployment, prev.deployment);
            assert_eq!(
                bounds.advance_authenticated(&prev, &foreign, &OwnedPlaintexts::new()),
                Err(CreditSafetyError::SuccessorMismatch)
            );
        }
    }

    #[test]
    fn small_token_fund_is_a_fast_path_not_a_channel_wide_cap() {
        let mut prev = state(U256::from(100u64));
        prev.balance_state.token_count = 2;
        prev.balance_state.token_registry[1] = 9;
        prev.channel_fund.amounts[1] = wide_fund();
        let bounds = ChannelCreditBounds::bootstrap(&prev, &OwnedPlaintexts::new()).unwrap();
        let next = child(&prev, &[(0, 0), (2, 0)]);
        let updated = bounds
            .advance_authenticated(&prev, &next, &OwnedPlaintexts::new())
            .unwrap();
        assert_eq!(updated.upper_bounds[2][0], Some(100));
        assert_eq!(updated.upper_bounds[2][1], None);
    }

    #[test]
    fn wide_fund_accepts_bounded_hidden_redistribution_and_keeps_other_cells() {
        let prev = state(wide_fund());
        let known = BTreeMap::from([((0, 0), 10), ((1, 0), 20), ((2, 0), 0)]);
        let bounds = ChannelCreditBounds::from_known_openings(&prev, &known).unwrap();
        let next = child(&prev, &[(0, 0), (2, 0)]);
        let updated = bounds
            .advance_authenticated(&prev, &next, &OwnedPlaintexts::new())
            .unwrap();
        assert_eq!(updated.upper_bounds[0][0], Some(10));
        assert_eq!(updated.upper_bounds[2][0], Some(10));
        assert_eq!(updated.upper_bounds[1][0], Some(20));
        assert_eq!(updated.state_digest, next.digest);
    }

    #[test]
    fn inclusive_u64_boundary_is_allowed_without_wrapping() {
        assert_eq!(add_bounds(Some(u64::MAX - 1), Some(1)), Some(u64::MAX));
        assert_eq!(add_bounds(Some(u64::MAX), Some(1)), None);
        let prev = state(wide_fund());
        let bounds = ChannelCreditBounds::from_known_openings(
            &prev,
            &BTreeMap::from([((0, 0), u64::MAX), ((2, 0), 0)]),
        )
        .unwrap();
        let next = child(&prev, &[(0, 0), (2, 0)]);
        assert_eq!(
            bounds
                .advance_authenticated(&prev, &next, &OwnedPlaintexts::new())
                .unwrap()
                .upper_bounds[2][0],
            Some(u64::MAX)
        );
    }

    #[test]
    fn only_changed_unknown_cells_require_recoverable_evidence() {
        let prev = state(wide_fund());
        let bounds = ChannelCreditBounds::bootstrap(&prev, &OwnedPlaintexts::new()).unwrap();
        let untouched = child(&prev, &[]);
        assert!(
            bounds
                .advance_authenticated(&prev, &untouched, &OwnedPlaintexts::new())
                .is_ok()
        );
        let next = child(&prev, &[(2, 0)]);
        let err = bounds
            .advance_authenticated(&prev, &next, &OwnedPlaintexts::new())
            .unwrap_err();
        assert_eq!(
            err,
            CreditSafetyError::RangeEvidenceRequired {
                slot: 2,
                token_slot: 0
            }
        );
        assert!(err.is_recoverable_range_error());
        assert_eq!(bounds.state_digest, prev.digest);
        let owned = BTreeMap::from([((2, 0), 31)]);
        assert_eq!(
            bounds
                .advance_authenticated(&prev, &next, &owned)
                .unwrap()
                .upper_bounds[2][0],
            Some(31)
        );
    }

    #[test]
    fn public_fund_growth_is_included_in_recipient_bound() {
        let prev = state(wide_fund());
        let bounds =
            ChannelCreditBounds::bootstrap(&prev, &BTreeMap::from([((2, 0), 10)])).unwrap();
        let mut next = child(&prev, &[(2, 0)]);
        next.channel_fund.amounts[0] += U256::from(7u64);
        assert_eq!(
            bounds
                .advance_authenticated(&prev, &next, &OwnedPlaintexts::new())
                .unwrap()
                .upper_bounds[2][0],
            Some(17)
        );
    }

    #[test]
    fn two_step_import_counts_allocation_when_fund_is_unchanged() {
        let prev = state(wide_fund());
        let bounds =
            ChannelCreditBounds::bootstrap(&prev, &BTreeMap::from([((2, 0), 10)])).unwrap();
        let mut imported = child(&prev, &[]);
        imported.channel_fund.amounts[0] += U256::from(7u64);
        imported.unallocated_confirmed_incoming = U256::from(7u64);
        let imported_bounds = bounds
            .advance_authenticated(&prev, &imported, &OwnedPlaintexts::new())
            .unwrap();
        assert_eq!(imported_bounds.upper_bounds[2][0], Some(10));
        let mut bundled = child(&imported, &[(2, 0)]);
        bundled.unallocated_confirmed_incoming = U256::from(0u64);
        assert_eq!(
            imported_bounds
                .advance_authenticated(&imported, &bundled, &OwnedPlaintexts::new())
                .unwrap()
                .upper_bounds[2][0],
            Some(17)
        );
    }

    #[test]
    fn public_credit_preflight_is_cell_scoped_and_checked() {
        let prev = state(wide_fund());
        let bounds =
            ChannelCreditBounds::bootstrap(&prev, &BTreeMap::from([((2, 0), 10)])).unwrap();
        assert!(bounds.can_credit(&prev, 2, 0, 7, None).is_ok());
        assert!(bounds.can_credit(&prev, 1, 0, 7, Some(20)).is_ok());
        assert!(matches!(
            bounds.can_credit(&prev, 1, 0, 7, None),
            Err(CreditSafetyError::RangeEvidenceRequired { .. })
        ));
        assert!(matches!(
            bounds.can_credit(&prev, 2, 0, u64::MAX, None),
            Err(CreditSafetyError::RangeEvidenceRequired { .. })
        ));
        assert!(matches!(
            bounds.can_credit(&prev, 3, 0, 1, None),
            Err(CreditSafetyError::InactiveCell { .. })
        ));
    }

    #[test]
    fn stale_or_malformed_bounds_are_never_silently_reset() {
        let prev = state(U256::from(100u64));
        let mut bounds = ChannelCreditBounds::bootstrap(&prev, &OwnedPlaintexts::new()).unwrap();
        let next = child(&prev, &[]);
        assert_eq!(
            bounds.validate_for(&next),
            Err(CreditSafetyError::StateMismatch)
        );
        bounds.upper_bounds.pop();
        assert!(matches!(
            bounds.validate_for(&prev),
            Err(CreditSafetyError::InvalidLayout(_))
        ));
    }

    #[test]
    fn serde_roundtrip_preserves_unknown_and_digest_binding() {
        let prev = state(wide_fund());
        let bounds = ChannelCreditBounds::bootstrap(&prev, &BTreeMap::from([((0, 0), 5)])).unwrap();
        let encoded = serde_json::to_string(&bounds).unwrap();
        let decoded: ChannelCreditBounds = serde_json::from_str(&encoded).unwrap();
        decoded.validate_for(&prev).unwrap();
        assert_eq!(decoded, bounds);
        assert_eq!(decoded.upper_bounds[1][0], None);
    }

    #[test]
    fn contradictory_plaintext_or_registry_remap_is_rejected() {
        let prev = state(U256::from(10u64));
        assert!(matches!(
            ChannelCreditBounds::bootstrap(&prev, &BTreeMap::from([((0, 0), 11)])),
            Err(CreditSafetyError::InconsistentPlaintext { .. })
        ));
        let bounds = ChannelCreditBounds::bootstrap(&prev, &OwnedPlaintexts::new()).unwrap();
        let mut next = child(&prev, &[]);
        next.balance_state.token_registry[0] = 1;
        assert_eq!(
            bounds.advance_authenticated(&prev, &next, &OwnedPlaintexts::new()),
            Err(CreditSafetyError::RegistryChanged)
        );
    }

    /// `prev` plus one joined delegate slot whose row holds `cell` at token 0.
    fn joined(prev: &ChannelState, cell: crate::regev::RegevCiphertext, adds: u32) -> ChannelState {
        let mut next = child(prev, &[]);
        next.balance_state.delegate_count += 1;
        let mut row = crate::common::balance_state::zero_token_row();
        row[0] = cell;
        next.balance_state.enc_balances.push(row);
        let mut pending = [0u32; MAX_CHANNEL_TOKENS];
        pending[0] = adds;
        next.balance_state.pending_adds.push(pending);
        next.balance_state
            .regev_pk_digests
            .push(U256::from(77u64).into());
        next.balance_state.recipients.push(Address::default());
        next
    }

    /// A joined slot holds nothing: its opening cell is the canonical zero ciphertext with no
    /// credit on it. Any other ciphertext there is a hidden balance no proof bounds, which the
    /// decrypted-send AIR could never spend if it were at or above 2^64.
    #[test]
    fn a_joined_slot_must_open_at_the_canonical_zero() {
        let prev = state(U256::from(100u64));
        let bounds = ChannelCreditBounds::bootstrap(&prev, &OwnedPlaintexts::new()).unwrap();
        let zero = crate::common::balance_state::zero_ciphertext().clone();
        let honest = joined(&prev, zero.clone(), 0);
        let after = bounds
            .advance_authenticated(&prev, &honest, &OwnedPlaintexts::new())
            .expect("a join at the canonical zero advances");
        assert_eq!(after.upper_bounds[3][0], Some(0));

        let mut opaque = zero.clone();
        opaque.c1[0] += 1;
        for (what, next) in [
            ("a joiner-chosen ciphertext", joined(&prev, opaque, 0)),
            ("a zero cell with a credit count", joined(&prev, zero, 1)),
        ] {
            assert_eq!(
                bounds.advance_authenticated(&prev, &next, &OwnedPlaintexts::new()),
                Err(CreditSafetyError::InitialCellNotCanonical {
                    slot: 3,
                    token_slot: 0
                }),
                "{what}"
            );
        }
    }

    /// A genesis has no predecessor and no transition proof: every active cell must be opened
    /// exactly (the canonical zero, or a decryption under a key this signer holds).
    #[test]
    fn a_genesis_needs_an_exact_opening_of_every_active_cell() {
        let mut genesis = state(U256::from(100u64));
        genesis.balance_state.settled_tx_accumulator_root =
            crate::wallet_core::empty_settled_tx_accumulator_root();
        genesis.balance_state.enc_balances[1][0].c1[0] += 1;
        // The fund bound alone (`bootstrap`) would call the unopened cell "at most 100".
        assert_eq!(
            ChannelCreditBounds::bootstrap(&genesis, &OwnedPlaintexts::new())
                .unwrap()
                .upper_bounds[1][0],
            Some(100)
        );
        let zero_cells = BTreeMap::from([((0, 0), 0), ((2, 0), 0)]);
        assert_eq!(
            ChannelCreditBounds::opening(&genesis, &zero_cells),
            Err(CreditSafetyError::InitialCellNotCanonical {
                slot: 1,
                token_slot: 0
            })
        );
        let mut all = zero_cells.clone();
        all.insert((1, 0), 40);
        let bounds = ChannelCreditBounds::opening(&genesis, &all).expect("every cell opened");
        assert_eq!(bounds.upper_bounds[1][0], Some(40));
        bounds.validate_for(&genesis).unwrap();
        // An opening above the token fund is still refused.
        all.insert((1, 0), 101);
        assert!(matches!(
            ChannelCreditBounds::opening(&genesis, &all),
            Err(CreditSafetyError::InconsistentPlaintext { .. })
        ));
    }

    /// Hunt 5 P5-C1: a genesis whose settled-tx accumulator already holds leaves (for example a
    /// fabricated IMUI entry, claimable from the escrow after close) is refused by the genesis
    /// gate itself, so every genesis signer (CLI and browser) refuses it.
    #[test]
    fn a_genesis_with_a_non_empty_accumulator_is_refused() {
        let mut genesis = state(U256::from(100u64));
        genesis.balance_state.settled_tx_accumulator_root =
            crate::wallet_core::empty_settled_tx_accumulator_root();
        let zero_cells = BTreeMap::from([((0, 0), 0), ((1, 0), 0), ((2, 0), 0)]);
        ChannelCreditBounds::opening(&genesis, &zero_cells).expect("empty accumulator opens");
        let mut seeded = crate::wallet_core::default_settled_tx_accumulator();
        seeded.push(Bytes32::from_u32_slice(&[7; 8]).unwrap());
        genesis.balance_state.settled_tx_accumulator_root = Bytes32::from(seeded.get_root());
        assert_eq!(
            ChannelCreditBounds::opening(&genesis, &zero_cells),
            Err(CreditSafetyError::GenesisAccumulatorNotEmpty)
        );
    }

    #[test]
    fn maximum_width_funds_do_not_overflow_the_preflight() {
        let maximum = U256::from_u32_slice(&[u32::MAX; 8]).unwrap();
        let prev = state(maximum);
        let bounds = ChannelCreditBounds::bootstrap(&prev, &BTreeMap::from([((2, 0), 0)])).unwrap();
        assert!(bounds.can_credit(&prev, 2, 0, 5, None).is_ok());
        // Fund representability is the deposit/transition verifier's separate responsibility;
        // this range-only helper never adds full-width U256 values or promises deposit validity.
    }
}
