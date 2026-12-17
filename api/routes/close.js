const { Router } = require('express');
const fs = require('fs');
const { cli, wc, RPC, rollupOf, readJson, chainId, DEVNET_CHAIN_ID } = require('../lib/cli');
const { withLock } = require('../lib/lock');
const { findActiveTicket, upsertTicket } = require('../lib/tickets');
const { closeTimingRefusal } = require('../lib/close-timing');
const { postedHeadAwaitingFinalization } = require('../lib/posted-head-close');

const router = Router({ mergeParams: true });

// SECURITY (signer-independent exit review, Round 2 §6): every route below forwards a
// caller-supplied `manager` straight to the CLI argv under ONE shared bearer token. On a public
// chain the close/settle/claim path is the native `public_close_publisher` driven by the delegate
// from its fixed deployment manifest, never this coordinator route, so — like the legacy routes in
// `full-withdrawal.js` — this whole router is devnet-only, and the manager must at least be a
// well-formed address before it reaches argv.
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
function requireLegacyDevnet(res) {
  if (chainId() !== DEVNET_CHAIN_ID) {
    res.status(409).json({
      error: 'legacy close CLI flow is disabled on public chains',
      detail: 'Public-chain close, finalization and materialization run through the delegate\'s native public_close_publisher against its pinned deployment manifest.',
    });
    return false;
  }
  return true;
}
function requireManager(req, res, needs) {
  const manager = req.body && req.body.manager;
  if (!manager) {
    res.status(400).json({ error: needs || 'needs { manager }' });
    return null;
  }
  if (typeof manager !== 'string' || !ADDRESS_RE.test(manager)) {
    res.status(400).json({ error: 'manager must be a 0x-prefixed 20-byte address' });
    return null;
  }
  return manager;
}

// CLOSE / CANCEL TIMING (Immunefi #105667, #104920, #104992): see ../lib/close-timing.js. The
// routes answer a timing refusal of the Manager with 409 and `{ code, retryAt, observedAt,
// waitSecs, error }` (plus a Retry-After header when there is a time to come back at).
//
// POSTED-HEAD CLOSE (Immunefi #104962): see ../lib/posted-head-close.js. While the rollup block
// that carries the channel's newest signed head is not finalized, neither that head nor its
// predecessor is closable; the CLI stops before proving. That is a wait, not a failure: 409
// `{ code: 'CLOSE_POSTED_HEAD_AWAITING_FINALIZATION', postedBlock, latestFinalizedBlock,
// retryAfterSecs, error }` plus Retry-After. No L1 time is known for it (the block finalizes, or
// is rolled back at the rollup's finalize deadline), so the caller polls at `retryAfterSecs`
// and must not change the head it asks for or cancel anything meanwhile.
const POSTED_HEAD_RETRY_AFTER_SECS = (() => {
  const secs = Number.parseInt(process.env.CLOSE_POSTED_HEAD_RETRY_AFTER_SECS || '', 10);
  return Number.isSafeInteger(secs) && secs > 0 ? secs : 60;
})();
// Answer a failed close/cancel CLI call: a timing refusal or a posted head awaiting finalization
// is a precise 409, anything else the existing 500.
function sendCloseError(res, e) {
  const refusal = closeTimingRefusal(e);
  if (refusal) {
    if (refusal.waitSecs !== null && typeof res.set === 'function') res.set('Retry-After', String(Math.max(1, refusal.waitSecs)));
    res.status(409).json(refusal);
    return;
  }
  const waiting = postedHeadAwaitingFinalization(e);
  if (waiting) {
    if (typeof res.set === 'function') res.set('Retry-After', String(POSTED_HEAD_RETRY_AFTER_SECS));
    res.status(409).json({
      ...waiting,
      retryAfterSecs: POSTED_HEAD_RETRY_AFTER_SECS,
      error: `the channel's newest signed head was posted in rollup block ${waiting.postedBlock ?? '(unknown)'}, which is not ` +
        `finalized yet (latest finalized rollup block ${waiting.latestFinalizedBlock ?? '(unknown)'}); nothing is closable until ` +
        'it finalizes or is rolled back. Retry the same request later.',
    });
    return;
  }
  console.error(e.stderr ? String(e.stderr) : (e.message || e));
  res.status(500).json({ error: String(e.stderr || e.message || e) });
}

// SECURITY (detached close signing — doc/tasks/close-detached-signing-design.md, Option A).
// The four heavy routes below (`/submit-intent`, `/challenge`, `/cancel`, and
// `full-withdrawal.js`'s `/request`) used to drive a CLI that DERIVED every co-signer's Falcon
// SECRET key in the API host process, so a single compromise of this host was full N-of-N custody
// of the channel. It no longer does: `close` and `cancel-close` consume the detached
// cosignatures already carried by the head state and verify them against the authenticated
// ChannelRecord. Argv and env are UNCHANGED — the fix is entirely inside the CLI, which is why
// there is nothing to update here beyond this note.
//
// `/request` (A26) never needed keys at all: CLOSE_REQUEST_ONLY makes the CLI return before any
// proving or key derivation.
//
// STILL TRUE, and NOT fixed by that change:
//   * every route here is gated by ONE shared bearer token; there is no per-member or per-caller
//     authorization anywhere in api/routes/ (design §8.2);
//   * the coordinator still chooses closeNonce / burnTxHash / snapshotMediumBlockNumber
//     unilaterally — no member signature covers them (design T-5 / §8.3). "N-of-N signed the
//     close" means "N-of-N signed the STATE".

// POST /api/v1/channel/:ch/close/request (A26)
// requestClose-only phase: freeze the channel (ClosePending, start grace) WITHOUT building the
// (heavy) close proof, so the caller controls timing. Pass { advanceTime } on a dev chain to
// fast-forward past the grace window via evm_increaseTime.
// 409 { code: 'ChannelThawing', retryAt } while the thaw that follows a cancel is open: the
// block producer is posting the block the cancelled freeze withheld; request again at `retryAt`.
router.post('/request', (req, res) => {
  const ch = Number(req.params.ch);
  withLock(ch, () => {
    if (!requireLegacyDevnet(res)) return;
    const manager = requireManager(req, res);
    if (!manager) return;
    const env = { CLOSE_REQUEST_ONLY: '1' };
    if (req.body && req.body.advanceTime) env.CLOSE_ADVANCE_TIME = String(req.body.advanceTime);
    const out = cli(ch, ['close', manager, RPC], env);
    res.json({ ok: true, log: out });
  }).catch(e => sendCloseError(res, e));
});

// POST /api/v1/channel/:ch/close/submit-intent (A28)
// Submit the close intent on an ALREADY-pending close (requestClose done via A26). Builds the heavy
// close proof and submits it; CLOSE_SKIP_REQUEST avoids re-calling requestClose (which would revert).
router.post('/submit-intent', (req, res) => {
  const ch = Number(req.params.ch);
  withLock(ch, () => {
    if (!requireLegacyDevnet(res)) return;
    const manager = requireManager(req, res);
    if (!manager) return;
    const sv = (req.body && req.body.verifier) || '';
    const ticket = findActiveTicket(ch, 'full_withdrawal');
    if (ticket) {
      ticket.status = 'close_pending';
      upsertTicket(ch, ticket);
    }
    const out = cli(ch, ['close', manager, RPC], { CLOSE_SV: sv, CLOSE_SKIP_REQUEST: '1' });
    if (ticket) {
      ticket.status = 'close_done';
      ticket.steps.close = { completedAt: Date.now() };
      upsertTicket(ch, ticket);
    }
    res.json({ ok: true, log: out });
  }).catch(e => sendCloseError(res, e));
});

// POST /api/v1/channel/:ch/close/challenge (A29)
// Replace a pending close with a newer signed state during the challenge period. Mechanically this
// is submitCloseIntent on an already-pending close with a strictly higher (epoch, state_version) —
// the SAME machinery as submit-intent (CLOSE_SKIP_REQUEST). The on-chain manager enforces the
// monotonic (epoch, version) ordering, so a non-newer challenge fails closed. PRECONDITION: this
// channel's head has advanced to a higher state_version than the pending close.
router.post('/challenge', (req, res) => {
  const ch = Number(req.params.ch);
  withLock(ch, () => {
    if (!requireLegacyDevnet(res)) return;
    const manager = requireManager(req, res);
    if (!manager) return;
    const sv = (req.body && req.body.verifier) || '';
    const out = cli(ch, ['close', manager, RPC], { CLOSE_SV: sv, CLOSE_SKIP_REQUEST: '1' });
    res.json({ ok: true, log: out });
  }).catch(e => sendCloseError(res, e));
});

// POST /api/v1/channel/:ch/close/cancel (A30)
// Cancel a pending close by proving the members kept operating at a higher state_version.
// Heavy (real MLE/WHIR proving). The CLI reconstructs the pending CloseIntent from the persisted
// close_intent_full.json and proves over the current (revived) head; soundness is in-circuit +
// on-chain (the manager injects the registered member-set commitment and matches the digest).
// A cancel is for a newer head that is NOT backable yet (its block was withheld by this freeze);
// a newer BACKED head replaces the pending close through /challenge instead.
// 409 { code: 'CancelTooEarly', retryAt }: the proof is saved; call again at `retryAt`.
// 409 { code: 'CloseAlreadyCancelledOnce', retryAt: null }: never retry; use /challenge.
// On success the channel is thawed until closeThawUntil; /request answers ChannelThawing until then.
router.post('/cancel', (req, res) => {
  const ch = Number(req.params.ch);
  withLock(ch, () => {
    if (!requireLegacyDevnet(res)) return;
    const manager = requireManager(req, res);
    if (!manager) return;
    const sv = (req.body && req.body.verifier) || '';
    const out = cli(ch, ['cancel-close', manager, RPC], sv ? { CANCEL_SV: sv } : {});
    res.json({ ok: true, log: out });
  }).catch(e => sendCloseError(res, e));
});

// POST /api/v1/channel/:ch/close/finalize (A31)
router.post('/finalize', (req, res) => {
  const ch = Number(req.params.ch);
  withLock(ch, () => {
    if (!requireLegacyDevnet(res)) return;
    const manager = requireManager(req, res);
    if (!manager) return;
    const ticket = findActiveTicket(ch, 'full_withdrawal');
    if (ticket) {
      ticket.status = 'settle_pending';
      upsertTicket(ch, ticket);
    }
    const out = cli(ch, ['settle', manager, RPC]);
    if (ticket) {
      ticket.status = 'settle_done';
      ticket.steps.settle = { completedAt: Date.now() };
      upsertTicket(ch, ticket);
    }
    res.json({ ok: true, log: out });
  }).catch(e => {
    console.error(e.stderr ? String(e.stderr) : (e.message || e));
    res.status(500).json({ error: String(e.stderr || e.message || e) });
  });
});

// POST /api/v1/channel/:ch/close/claim (A32)
// body: { manager, slot, recipient, tokenSlot? } — tokenSlot optional, default 0 (genesis
// token). Withdrawal claims are per (member slot, token slot) (multi-token §N-6); the CLI
// forwards the slot to the per-token claim prover, which resolves + proves the base
// token_index the Manager pays.
router.post('/claim', (req, res) => {
  const ch = Number(req.params.ch);
  withLock(ch, () => {
    if (!requireLegacyDevnet(res)) return;
    const { slot, recipient, tokenSlot } = req.body || {};
    const manager = requireManager(req, res, 'needs { manager, slot, recipient, tokenSlot? }');
    if (!manager) return;
    if (slot === undefined || !recipient) {
      res.status(400).json({ error: 'needs { manager, slot, recipient, tokenSlot? }' });
      return;
    }
    const ts = tokenSlot === undefined || tokenSlot === null ? '0' : String(tokenSlot);
    if (!/^[0-9]$/.test(ts)) {
      res.status(400).json({ error: 'tokenSlot must be 0..9' });
      return;
    }
    const ticket = findActiveTicket(ch, 'full_withdrawal');
    if (ticket) {
      ticket.status = 'claim_pending';
      upsertTicket(ch, ticket);
    }
    const out = cli(ch, ['claim', manager, String(slot), RPC, ts], { CLAIM_RECIPIENT: recipient });
    if (ticket) {
      ticket.status = 'claim_done';
      ticket.steps.claim = { completedAt: Date.now() };
      upsertTicket(ch, ticket);
    }
    res.json({ ok: true, log: out });
  }).catch(e => {
    console.error(e.stderr ? String(e.stderr) : (e.message || e));
    res.status(500).json({ error: String(e.stderr || e.message || e) });
  });
});

// POST /api/v1/channel/:ch/close/pull-credit (A33)
// Pull a previously-submitted withdrawal claim's ETH credit to the member's registered recipient
// (claimWithdrawalCredit). No proving. The recipient is the caller the contract requires.
router.post('/pull-credit', (req, res) => {
  const ch = Number(req.params.ch);
  withLock(ch, () => {
    if (!requireLegacyDevnet(res)) return;
    const { recipient } = req.body || {};
    const manager = requireManager(req, res, 'needs { manager, recipient }');
    if (!manager) return;
    if (!recipient) {
      res.status(400).json({ error: 'needs { manager, recipient }' });
      return;
    }
    const out = cli(ch, ['claim', manager, '0', RPC], { CLAIM_PULL_ONLY: '1', CLAIM_RECIPIENT: recipient });
    res.json({ ok: true, log: out });
  }).catch(e => {
    console.error(e.stderr ? String(e.stderr) : (e.message || e));
    res.status(500).json({ error: String(e.stderr || e.message || e) });
  });
});

// POST /api/v1/channel/:ch/close/post-close-claim (A34)
// Claim a late inter-channel delta that landed after the channel was finalized. Heavy (real
// MLE/WHIR proving). The receiver decrypts its own delta from the persisted source InterChannelTx;
// the circuit proves the tx's inclusion in the finalized settled-tx accumulator. Soundness is
// in-circuit + on-chain (the manager recomputes the shared-native nullifier and caps the fund).
router.post('/post-close-claim', (req, res) => {
  const ch = Number(req.params.ch);
  withLock(ch, () => {
    if (!requireLegacyDevnet(res)) return;
    const { slot, recipient, incomingTxIndex, sourceTx } = req.body || {};
    const manager = requireManager(req, res, 'needs { manager, slot, recipient, incomingTxIndex }');
    if (!manager) return;
    if (slot === undefined || !recipient || incomingTxIndex === undefined) {
      res.status(400).json({ error: 'needs { manager, slot, recipient, incomingTxIndex }' });
      return;
    }
    const env = { CLAIM_RECIPIENT: recipient };
    if (sourceTx) env.POST_CLOSE_SOURCE_TX = sourceTx;
    const out = cli(ch, ['post-close-claim', manager, String(slot), String(incomingTxIndex), RPC], env);
    res.json({ ok: true, log: out });
  }).catch(e => {
    console.error(e.stderr ? String(e.stderr) : (e.message || e));
    res.status(500).json({ error: String(e.stderr || e.message || e) });
  });
});

module.exports = router;
module.exports.closeTimingRefusal = closeTimingRefusal;
