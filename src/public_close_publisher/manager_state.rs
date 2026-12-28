//! Whether the manager is in a state that permits submission or finalization.

use super::*;

pub(super) fn validate_manager_for_submit(
    manager: &ManagerObservation,
    deployment: &ObservedDeployment,
    expected: &ExpectedClose,
) -> Result<Option<PublicCloseProgress>> {
    match manager.status {
        0 => return Ok(Some(PublicCloseProgress::AwaitingCloseRequest)),
        1 => {}
        2 => {
            return Err(PublicClosePublisherError::Conflict(
                "manager is already Closed before the journaled exact finalizer was confirmed"
                    .into(),
            ));
        }
        value => {
            return Err(PublicClosePublisherError::Evidence(format!(
                "manager returned invalid lifecycle status {value}"
            )));
        }
    }
    if manager.current_close_freeze_nonce != expected.close_freeze_nonce {
        return Err(PublicClosePublisherError::Conflict(format!(
            "manager freeze nonce {} differs from proof nonce {}",
            manager.current_close_freeze_nonce, expected.close_freeze_nonce
        )));
    }
    if manager.close_request_generation == 0
        || deployment.materializer_frozen_generation != manager.close_request_generation
    {
        return Err(PublicClosePublisherError::Evidence(
            "materializer is not frozen for the Manager's exact close-request generation".into(),
        ));
    }
    if let Some(pending) = &manager.pending {
        if pending_matches(pending, expected) {
            return Ok(None);
        }
        if !can_replace_pending(pending, expected) {
            return Err(PublicClosePublisherError::Conflict(
                "a different equal-or-newer close is already pending; artifact is stale/conflicting"
                    .into(),
            ));
        }
        // Mirror of `ChannelSettlementManager.submitCloseIntent` (Immunefi #104922): the pending
        // close's own `challengeDeadline` is the ONLY admission bound for a strictly newer
        // replacement. The former fixed `closeChallengeHorizon + min(challengePeriod, 3600)` end
        // is gone on-chain (it left a rung landing there a zero-second response window), so a
        // check against it here would refuse a replacement the Manager admits. Every admitted
        // replacement gets `challengeDeadline >= now + min(challengePeriod, 3600)`.
        //
        // Hunt-2 T1-1 exception, same as the Manager: a pending close whose backing is no longer
        // current (a block of the channel was posted after it was admitted) can never finalize
        // (`CloseBackingNotCurrent`) and stays replaceable by a strictly newer backed head at any
        // time, its own deadline included. Only an observation that READ the backing as stale
        // opens this; an unread one keeps the deadline bound.
        let pending_is_stale = manager.pending_close_backing_current == Some(false);
        if manager.block_timestamp > pending.challenge_deadline && !pending_is_stale {
            return Err(PublicClosePublisherError::Conflict(format!(
                "newer public artifact arrived after the pending close's challenge deadline {}",
                pending.challenge_deadline
            )));
        }
        return Ok(None);
    }
    let eligible_at = manager.close_requested_at.checked_add(600).ok_or_else(|| {
        PublicClosePublisherError::Evidence("close grace timestamp overflow".into())
    })?;
    if manager.close_requested_at == 0 {
        return Err(PublicClosePublisherError::Evidence(
            "ClosePending manager has neither a request timestamp nor pending intent".into(),
        ));
    }
    if manager.block_timestamp < eligible_at {
        return Ok(Some(PublicCloseProgress::AwaitingGrace {
            eligible_at,
            durable_time: manager.block_timestamp,
        }));
    }
    Ok(None)
}

pub(super) fn validate_manager_for_finalize(
    manager: &ManagerObservation,
    expected: &ExpectedClose,
    expected_close_request_generation: u64,
) -> Result<Option<PublicCloseProgress>> {
    if manager.close_request_generation != expected_close_request_generation {
        return Err(PublicClosePublisherError::Conflict(format!(
            "manager closeRequestGeneration {} differs from journaled finalizer era {}",
            manager.close_request_generation, expected_close_request_generation
        )));
    }
    if manager.status != 1 {
        return Err(PublicClosePublisherError::Conflict(
            "manager is not ClosePending for the exact guarded finalization".into(),
        ));
    }
    let pending = manager.pending.as_ref().ok_or_else(|| {
        PublicClosePublisherError::Evidence(
            "ClosePending manager has no active pending close".into(),
        )
    })?;
    if !pending_matches(pending, expected) {
        return Err(PublicClosePublisherError::Conflict(
            "pending close changed after proof submission; guarded finalizer will not be emitted"
                .into(),
        ));
    }
    // Hunt-2 T1-1: `_finalizeClose` reverts `CloseBackingNotCurrent` while a block the channel
    // posted after this close was admitted is not processed by its backing. Never emit a
    // finalizer that must revert (a reverted local transaction is a hard journal error). The
    // state is not final: the block's removal (`rollbackPost`) makes the close current again,
    // and otherwise a newer backed head replaces it, so this is reported and re-read next run.
    if manager.pending_close_backing_current == Some(false) {
        return Err(PublicClosePublisherError::Conflict(
            "the pending close's backing is not current (CloseBackingNotCurrent): a block of the \
             channel was posted after this close was admitted, so finalization would revert; \
             the close must be replaced by a head whose backing processed that block"
                .into(),
        ));
    }
    if manager.block_timestamp <= pending.challenge_deadline {
        return Ok(Some(PublicCloseProgress::AwaitingChallengeDeadline {
            challenge_deadline: pending.challenge_deadline,
            durable_time: manager.block_timestamp,
        }));
    }
    Ok(None)
}
