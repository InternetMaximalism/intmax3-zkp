//! The close timing a deployment promises, and why a deployment may be refused for it.

use super::*;

/// The Manager state the close/cancel timing rules read, at one L1 block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloseTimingView {
    /// Timestamp of the L1 block every other field was read at.
    pub block_timestamp: u64,
    /// `closeThawUntil()`: zero before the first cancel.
    pub close_thaw_until: u64,
    /// `closeChallengeHorizon()`: the era's first intent time plus `2 * challengePeriod` while a
    /// close intent is pending, zero otherwise.
    pub close_challenge_horizon: u64,
    /// The immutable `challengePeriod()`.
    pub challenge_period: u64,
    /// `cancelledCloseIntent(pendingClose.closeIntentDigest)`.
    pub pending_close_cancelled_once: bool,
}

/// A close or cancel transaction the Manager would revert for a TIMING reason. Client-side
/// mirror of `ChannelThawing(uint64)`, `CancelTooEarly(uint64)` and `CloseAlreadyCancelledOnce()`
/// (Immunefi #105667, #104920, #104992), so a client names the exact time to come back at (or
/// that it never should) instead of signing a transaction that reverts and retrying it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseTimingRefusal {
    /// `requestClose*` reverts until `thaw_until`: a cancel thawed the channel so that the block
    /// the cancelled freeze withheld can post.
    ChannelThawing { thaw_until: u64, observed_at: u64 },
    /// `cancelClose` reverts until `not_before`: a close cannot be cancelled before anyone had
    /// time to answer it with a newer backed state.
    CancelTooEarly { not_before: u64, observed_at: u64 },
    /// `cancelClose` of this close-intent digest can never be admitted again: it has had its one
    /// cancel. It stays replaceable by a strictly newer BACKED state (`submitCloseIntent`).
    CloseAlreadyCancelledOnce,
}

impl CloseTimingRefusal {
    /// The Solidity error name.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ChannelThawing { .. } => "ChannelThawing",
            Self::CancelTooEarly { .. } => "CancelTooEarly",
            Self::CloseAlreadyCancelledOnce => "CloseAlreadyCancelledOnce",
        }
    }

    /// The first L1 timestamp at which the same transaction is admitted; `None` when waiting
    /// cannot help and the transaction must not be retried.
    pub fn retry_at(&self) -> Option<u64> {
        match *self {
            Self::ChannelThawing { thaw_until, .. } => Some(thaw_until),
            Self::CancelTooEarly { not_before, .. } => Some(not_before),
            Self::CloseAlreadyCancelledOnce => None,
        }
    }

    /// One-line machine-readable form: `{"code", "retryAt", "observedAt", "waitSecs"}` with
    /// `retryAt` / `waitSecs` null when the refusal is permanent.
    pub fn to_json(&self) -> Value {
        let observed_at = match *self {
            Self::ChannelThawing { observed_at, .. } | Self::CancelTooEarly { observed_at, .. } => {
                Some(observed_at)
            }
            Self::CloseAlreadyCancelledOnce => None,
        };
        serde_json::json!({
            "code": self.code(),
            "retryAt": self.retry_at(),
            "observedAt": observed_at,
            "waitSecs": self.retry_at().zip(observed_at).map(|(at, now)| at.saturating_sub(now)),
        })
    }
}

impl std::fmt::Display for CloseTimingRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::ChannelThawing {
                thaw_until,
                observed_at,
            } => write!(
                f,
                "ChannelThawing({thaw_until}): a cancel thawed this channel so the block the \
                 cancelled freeze withheld can post; no close can be requested before L1 time \
                 {thaw_until} ({} s after the observed L1 time {observed_at}). Request the close \
                 at or after that time; do not retry before it",
                thaw_until.saturating_sub(observed_at)
            ),
            Self::CancelTooEarly {
                not_before,
                observed_at,
            } => write!(
                f,
                "CancelTooEarly({not_before}): the pending close cannot be cancelled before L1 \
                 time {not_before} ({} s after the observed L1 time {observed_at}). Until then a \
                 newer BACKED state replaces it directly (submitCloseIntent); cancel at or after \
                 that time only if the newer head is still not backable",
                not_before.saturating_sub(observed_at)
            ),
            Self::CloseAlreadyCancelledOnce => write!(
                f,
                "CloseAlreadyCancelledOnce(): the pending close has already been cancelled once \
                 and can never be cancelled again. It can only be replaced by a strictly newer \
                 backed state (submitCloseIntent) before its challenge deadline; do not retry the \
                 cancel"
            ),
        }
    }
}

impl CloseTimingView {
    /// Mirror of `_requestClose`: `block.timestamp < closeThawUntil` reverts `ChannelThawing`.
    /// The transaction is mined after the observed block, so "admitted at the observed time"
    /// implies "admitted when mined".
    pub fn close_request_refusal(&self) -> Option<CloseTimingRefusal> {
        (self.block_timestamp < self.close_thaw_until).then_some(
            CloseTimingRefusal::ChannelThawing {
                thaw_until: self.close_thaw_until,
                observed_at: self.block_timestamp,
            },
        )
    }

    /// Mirror of the Manager's `notBefore`: the era's first intent time
    /// (`closeChallengeHorizon - 2 * challengePeriod`) plus
    /// `min(MIN_CLOSE_RESPONSE_SECS, challengePeriod / 2)`. `None` while no close intent is
    /// pending (the horizon is zero), when there is nothing to cancel.
    pub fn cancel_not_before(&self) -> Option<u64> {
        if self.close_challenge_horizon == 0 {
            return None;
        }
        self.close_challenge_horizon
            .checked_sub(self.challenge_period.checked_mul(2)?)?
            .checked_add((self.challenge_period / 2).min(MIN_CLOSE_RESPONSE_SECS))
    }

    /// Mirror of the timing checks of `cancelClose`. The permanent refusal is reported first: a
    /// close that has had its one cancel is not worth waiting for.
    pub fn cancel_close_refusal(&self) -> Option<CloseTimingRefusal> {
        if self.pending_close_cancelled_once {
            return Some(CloseTimingRefusal::CloseAlreadyCancelledOnce);
        }
        let not_before = self.cancel_not_before()?;
        (self.block_timestamp < not_before).then_some(CloseTimingRefusal::CancelTooEarly {
            not_before,
            observed_at: self.block_timestamp,
        })
    }
}
