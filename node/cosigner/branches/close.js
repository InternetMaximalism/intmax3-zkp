'use strict';
// OWN-ACTION + ABNORMAL branches for the close game (DESIGN.md §3.5, §3.7). The co-signer drives
// cooperative close steps it initiated, and reacts defensively to closes observed on-chain that
// froze a STALE state (it holds a strictly-newer N-of-N head ⇒ challenge A29 or cancel A30). The
// on-chain manager + verifier are the ultimate gate (monotonic _isNewer, member-set commitment).

const { SIGNALS } = require('../state-machine');
const policy = require('../../common/policy');
const wire = require('../../common/wire');

// --- Close / cancel timing (Immunefi #105667, #104920, #104992) ---
// ChannelSettlementManager admits a cancel only min(3600 s, challengePeriod / 2) after the era's
// first intent (CancelTooEarly(notBefore)), admits ONE cancel per close-intent digest
// (CloseAlreadyCancelledOnce()), and after a cancel refuses every requestClose until
// closeThawUntil (ChannelThawing(thawUntil)). `channel_member` checks these before it signs and
// prints `close-timing-refusal: {"code","retryAt","observedAt","waitSecs"}` on stderr; `retryAt`
// is null when waiting cannot help.
const CLOSE_TIMING_REFUSAL_RE = /close-timing-refusal: (\{[^\n]*\})/;
// hunt-2 T1-1 (L1 rule): a block of a frozen channel may still post, and `_finalizeClose` then
// reverts CloseBackingNotCurrent() for a pending close whose backing predates that block. Such a
// close never finalizes while the block stands; it is replaced by a newer backed head, which the
// Manager admits at ANY time for a stale close (also past its challenge deadline, with a fresh
// full challenge period). `channel_member settle` reports it as a refusal with retryAt null.
// There is no local deadline check on a replacement in this file, and none must be added.
// `CancelCloseReplay`: the CLI refuses, before proving, a cancel whose proof the Manager has
// already consumed. Like `CloseAlreadyCancelledOnce` it is final for that close: replace instead.
const CLOSE_TIMING_CODES = new Set(['ChannelThawing', 'CancelTooEarly', 'CloseAlreadyCancelledOnce', 'CancelCloseReplay', 'CloseBackingNotCurrent']);
function closeTimingRefusal(e) {
  const text = [e && e.stderr, e && e.stdout, e && e.message].filter(Boolean).map(String).join('\n');
  const match = CLOSE_TIMING_REFUSAL_RE.exec(text);
  if (!match) return null;
  let refusal;
  try { refusal = JSON.parse(match[1]); } catch (error) { return null; }
  if (!refusal || !CLOSE_TIMING_CODES.has(refusal.code)) return null;
  const retryAt = Number.isSafeInteger(refusal.retryAt) && refusal.retryAt >= 0 ? refusal.retryAt : null;
  return { code: refusal.code, retryAt };
}
// `channel_member close` run with CLOSE_REQUIRE_LATEST_HEAD=1 stops before any proof when this
// host's newest signed head is not backable on L1 yet, and prints
// `close-head-refusal: {"code":"LatestHeadNotBackable",...}` on stderr (hunt-2 T1-2). That line is
// how "replace" is told apart from "cancel": a backable newer head replaces the stale close; a
// head whose block is not posted/finalized cannot, and a cancel revives it instead.
const CLOSE_HEAD_REFUSAL_RE = /close-head-refusal: (\{[^\n]*\})/;
function closeHeadRefusal(e) {
  const text = [e && e.stderr, e && e.stdout, e && e.message].filter(Boolean).map(String).join('\n');
  const match = CLOSE_HEAD_REFUSAL_RE.exec(text);
  if (!match) return null;
  let refusal;
  try { refusal = JSON.parse(match[1]); } catch (error) { return null; }
  if (!refusal || refusal.code !== 'LatestHeadNotBackable') return null;
  return { code: refusal.code };
}
// The deferred defense is resumed by the timer tick, never by re-running the heavy CLI from the
// chain watcher: a thrown handler error wedges the watcher cursor and re-dispatches the same
// event every poll. The wall clock may run ahead of L1 time by a few slots, so a resume that is
// refused once more waits at least this long before the next one.
const STALE_CLOSE_DEFERRED_KEY = 'staleCloseDeferred';
const MIN_STALE_CLOSE_REDEFER_SECS = 30;
// A round in which NO response got through (hunt-2 J2-01) is retried by the timer with this
// backoff: 60 s, 120 s, ... capped at 15 min. Each round runs each response at most once. The
// retries end when the close is no longer pending or our head is no longer newer (checked on L1
// before every resume) and, as a last bound, after this many failed rounds (about two days at
// the cap), where the operator alert stays raised.
const STALE_CLOSE_RETRY_BASE_SECS = 60;
const STALE_CLOSE_RETRY_MAX_SECS = 900;
const MAX_STALE_CLOSE_FAILED_ROUNDS = 200;
function staleCloseRetryDelaySecs(failedRounds) {
  const exponent = Math.min(Math.max(Number(failedRounds) || 1, 1) - 1, 10);
  return Math.min(STALE_CLOSE_RETRY_BASE_SECS * (2 ** exponent), STALE_CLOSE_RETRY_MAX_SECS);
}
const nowSecs = () => Math.floor(Date.now() / 1000);
const deferredStaleClose = (store) => (store && typeof store.get === 'function' && store.get(STALE_CLOSE_DEFERRED_KEY)) || null;

// --- OWN: drive cooperative close steps (timer-driven) ---
async function driveCloseStep(event, ctx) {
  const { cli, ch, rpc, store, log } = ctx;
  const step = event.step; // 'finalize'
  if (step === 'finalize') {
    const actionId = `finalize:${ch.id}:${event.closeIntentDigest || ''}`;
    if (!store.claimAction(actionId, { retryPending: true })) return;
    try {
      await cli.run(ch.id, ch.workDir, ['settle', ch.manager, rpc]);
      store.completeAction(actionId, 'ok');
      log.info({ event: 'CLOSE_FINALIZED_DRIVEN', channel: ch.id });
    } catch (e) {
      const refusal = closeTimingRefusal(e);
      if (refusal && refusal.code === 'CloseBackingNotCurrent') {
        // Replace, do not retry: the action is completed so the timer never runs this finalizer
        // again, and one replacement round is started for the pending close.
        store.completeAction(actionId, 'backing-not-current');
        return replaceCloseWithStaleBacking(event, ctx);
      }
      store.releaseAction(actionId);
      log.error({ event: 'CLOSE_FINALIZE_FAILED', channel: ch.id, error: String(e.stderr || e.message || e) });
      throw e;
    }
  }
}

// The pending close cannot finalize (CloseBackingNotCurrent): a block of the channel posted after
// its backing. If our signed head is newer than that close, answer it through the same rounds as
// a stale close, replacement first (the block that made the close stale is what makes our newer
// head backable). If it is not newer, this host has nothing to replace it with: alert once.
async function replaceCloseWithStaleBacking(event, ctx) {
  const { ch, store, alert, cli, log } = ctx;
  const pending = await readOnChainPending(ctx, event).catch(() => null);
  const ourHead = readHeadVersion(cli, ch);
  const digest = (pending && pending.closeIntentDigest) || event.closeIntentDigest || '';
  if (!pending || !ourHead || policy.compareVersion(ourHead, pending) <= 0) {
    await alert.raise('attack', ch.id, 'CLOSE_BACKING_NOT_CURRENT',
      'the pending close cannot finalize: a block of this channel was posted after its backing (CloseBackingNotCurrent). ' +
      'It must be replaced by a newer backed head; this host holds no signed head above it ' +
      '(the head of the posted block can be closed in posted-head mode once that block is final)',
      { pendingDigest: digest, ourHead, pending });
    return { finalize: 'backing-not-current', replaced: false };
  }
  const actionId = `stale-close:replace:${digest}:backing-not-current`;
  if (!store.claimAction(actionId, { retryPending: true })) return { finalize: 'backing-not-current', replaced: false };
  await alert.raise('warn', ch.id, 'CLOSE_BACKING_NOT_CURRENT',
    'the pending close cannot finalize: a block of this channel was posted after its backing (CloseBackingNotCurrent); ' +
    'replacing it with our newer head instead of retrying the finalizer',
    { pendingDigest: digest, ourHead, pending });
  const outcome = await respondToStaleClose(ctx, { actionId, response: 'replace', pending, txHash: 'backing-not-current' });
  log.info({ event: 'CLOSE_BACKING_NOT_CURRENT_ANSWERED', channel: ch.id, closeIntentDigest: digest, outcome });
  return { finalize: 'backing-not-current', outcome };
}

async function drivePwFinalize(event, ctx) {
  const { cli, ch, rpc, store, log } = ctx;
  const actionId = `pw-finalize:${ch.id}:${event.authDigest || ''}`;
  if (!store.claimAction(actionId, { retryPending: true })) return;
  try {
    await cli.run(ch.id, ch.workDir, ['pw-finalize', rpc]);
    store.completeAction(actionId, 'ok');
    log.info({ event: 'PW_FINALIZED_DRIVEN', channel: ch.id });
  } catch (e) {
    store.releaseAction(actionId);
    log.error({ event: 'PW_FINALIZE_FAILED', channel: ch.id, error: String(e.stderr || e.message || e) });
    throw e;
  }
}

// Compatibility bridge for the delegate's typed ApiClient. Peer co-sign traffic terminates on the
// hardened co-signer HTTP service (default :8200), while the legacy native withdrawal-claim
// prover lives in the coordinator API (default :8100). Proxy only the configured manager and
// bounded scalar fields; the downstream CLI/circuit/on-chain verifier remain authoritative.
//
// This is a COOPERATIVE compatibility service. A real delegate instead uses its local
// claim-delegation export (`wallet_claim_delegation`) and submits directly; its Regev secret is not present here and
// this route must never be treated as that delegate's censorship-resistant recovery path.
async function proxyCloseClaim(event, ctx) {
  const { api, ch, log } = ctx;
  const body = (event && event.body) || {};
  const manager = String(body.manager || '');
  const configuredManager = String(ch.manager || '');
  if (!/^0x[0-9a-fA-F]{40}$/.test(manager)
      || manager.toLowerCase() !== configuredManager.toLowerCase()) {
    return { ok: false, status: 400, body: { error: 'manager must equal the configured channel manager' } };
  }
  const slot = Number(body.slot);
  if (!Number.isSafeInteger(slot) || slot < 0 || slot >= (1 << 20)) {
    return { ok: false, status: 400, body: { error: 'slot must be an integer in 0..1048575' } };
  }
  const recipient = String(body.recipient || '');
  if (!/^0x[0-9a-fA-F]{40}$/.test(recipient)) {
    return { ok: false, status: 400, body: { error: 'recipient must be a 20-byte address' } };
  }
  const tokenSlot = body.tokenSlot === undefined || body.tokenSlot === null
    ? 0
    : Number(body.tokenSlot);
  if (!Number.isSafeInteger(tokenSlot) || tokenSlot < 0 || tokenSlot > 9) {
    return { ok: false, status: 400, body: { error: 'tokenSlot must be an integer in 0..9' } };
  }
  const result = await api.closeClaim(ch.id, { manager, slot, recipient, tokenSlot });
  log.info({ event: 'CLOSE_CLAIM_PROXIED', channel: ch.id, slot, recipient, tokenSlot });
  return { ok: true, status: 200, body: result };
}

// --- ABNORMAL: a close was observed on-chain ---
// CloseRequested can only be emitted by a registered member (the on-chain requestClose gates on
// isMemberRecipient), so advancing to CLOSE_PENDING (which pauses new co-signing) is the safe
// response. We additionally alert when the request was not one we initiated so an operator is aware.
async function onCloseObserved(event, ctx) {
  const { ch, store, log, alert } = ctx;
  ctx.sm.signal(SIGNALS.CLOSE_REQUESTED);
  const ours = Boolean(store.findTicket((t) => t.type === 'full_withdrawal' && t.status && t.status.startsWith('close')));
  log.info({ event: 'CLOSE_REQUESTED_OBSERVED', channel: ch.id, txHash: event.txHash, ours });
  if (!ours) {
    await alert.raise('warn', ch.id, 'CLOSE_REQUESTED_BY_OTHER',
      'a close was requested that this operator did not initiate; new co-signing paused pending intent reconciliation',
      { txHash: event.txHash, requester: event.args && event.args.requester });
  }
}

// Finalized lifecycle observations must reconcile the local signing state machine too. Merely
// logging them leaves a process permanently in CLOSE_SUBMITTED after another member cancels, or
// incorrectly able to resume from ACTIVE after a close has finalized. These events are dispatched
// only from the finalized/hash-authenticated watcher range.
async function onCloseCancelled(event, ctx) {
  const { ch, log, store } = ctx;
  if (store && typeof store.set === 'function') store.set('closeFinalizedObserved', false);
  ctx.sm.signal(SIGNALS.CANCELLED);
  log.info({
    event: 'CLOSE_CANCELLED_RECONCILED',
    channel: ch.id,
    closeIntentDigest: event.args && event.args.closeIntentDigest,
    txHash: event.txHash,
  });
}

async function onCloseFinalized(event, ctx) {
  const { ch, log, store } = ctx;
  // Keep this fact orthogonal to the defensive-mode state-machine sink. A process that entered
  // DEFENSIVE before finalization still needs to expose the fail-closed claim prover afterwards.
  if (store && typeof store.set === 'function') store.set('closeFinalizedObserved', true);
  ctx.sm.signal(SIGNALS.FINALIZED);
  log.info({
    event: 'CLOSE_FINALIZED_RECONCILED',
    channel: ch.id,
    closeIntentDigest: event.args && event.args.closeIntentDigest,
    txHash: event.txHash,
  });
}

// CloseSubmitted / SpecialCloseSubmitted: decide cooperate vs challenge/cancel. The pending close's
// (epoch, version) is read from the AUTHORITATIVE on-chain getPendingClose() getter (NOT our own
// persisted intent and not the event payload). This distinction is load-bearing when two close
// transitions land in one finalized block: the first log is canonical, but it is no longer the
// pending state at that block's end. A digest match only tells us who originally authored the
// intent; it must never override version ordering. In particular, a previously-authored intent can
// be replayed after cancellation, after this signer has advanced to a newer N-of-N head.
async function onCloseIntentObserved(event, ctx) {
  const { ch, store, log, alert, cli, rpc } = ctx;
  ctx.sm.signal(SIGNALS.CLOSE_SUBMITTED);

  const ourHead = readHeadVersion(cli, ch);
  const pending = await readOnChainPending(ctx, event);
  if (!ourHead || !pending) {
    await alert.raise('warn', ch.id, 'CLOSE_RECONCILE_FAILED', 'could not read pending close from chain to compare with local head', { txHash: event.txHash });
    return;
  }

  const ourDigest = ourCloseIntentDigest(cli, ch);
  const isOurs = ourDigest && pending.closeIntentDigest && ourDigest.toLowerCase() === String(pending.closeIntentDigest).toLowerCase();
  const cmp = policy.compareVersion(ourHead, pending); // 1 => our head strictly newer than the close

  if (cmp <= 0) {
    // It froze a state at/after our head ⇒ legitimate exit. `isOurs` is diagnostic only: an old
    // locally-authored intent is still stale once our signed head has advanced past it.
    log.info({ event: 'CLOSE_LEGITIMATE', channel: ch.id, ourHead, pending, isOurs });
    return;
  }

  // STALE close freezing an OLDER state ⇒ defend with a newer head, including when the digest
  // matches an intent we authored before advancing our local signed head.
  const response = policy.staleCloseResponse(ctx.policy);
  // Cancellation restores the freeze nonce, so an identical close-intent digest can lawfully
  // appear again in a distinct transaction. Bind deduplication to the observation as well as the
  // digest: retries of this event remain idempotent, while a later replay is defended again.
  const actionId = `stale-close:${response}:${pending.closeIntentDigest || ''}:${event.txHash || ''}`;
  if (!store.claimAction(actionId, { retryPending: true })) return;
  await alert.raise('attack', ch.id, 'STALE_CLOSE_DETECTED',
    `pending close froze v${pending.stateVersion}@e${pending.epoch} but our head is v${ourHead.stateVersion}@e${ourHead.epoch}`,
    { response, txHash: event.txHash, pendingDigest: pending.closeIntentDigest, isOurs: Boolean(isOurs) });
  // Never throws for a failed response (hunt-2 J2-01): the watcher cursor must advance, and the
  // timer owns every retry.
  await respondToStaleClose(ctx, { actionId, response, pending, txHash: event.txHash });
}

// Answer a stale close: one ROUND. A round tries the two lawful responses in the configured
// order (default: replace, then cancel), each at most once, and stops at the first that goes
// through (hunt-2 T1-2, J2-01).
//
//   replace  `close` with CLOSE_SKIP_REQUEST=1 and CLOSE_REQUIRE_LATEST_HEAD=1: our newest head
//            takes the stale close's place. Possible only when that head is backable on L1. When it
//            is not, the CLI says so before proving (`close-head-refusal`) and the round goes on to
//            the cancel at no cost.
//   cancel   `cancel-close`: the pending close is read from L1 (it need not be one this host
//            submitted), our newest head revives the channel and the thaw lets the withheld block
//            post. `CancelTooEarly` defers the round to the L1 time the Manager named; the proof is
//            saved and reused. `CloseAlreadyCancelledOnce` means a cancel can never be admitted:
//            the round then tries a replacement by the newest BACKABLE head, older predecessors
//            included (CLOSE_REQUIRE_LATEST_HEAD unset), which is all that is left.
//
// Outcomes, none of which throws (a throw from a chain handler wedges the watcher cursor and
// re-runs the heavy CLI on every poll; a throw from the timer repeats it every tick):
//   { done }           a response was accepted;
//   { deferredUntil }  the cancel is admitted only from that L1 time; the timer resumes then;
//   { failed, retryAt } no response got through: the timer runs another round at `retryAt`
//                      (60 s, 120 s, ... 15 min), until the close stops being pending, our head
//                      stops being newer, or MAX_STALE_CLOSE_FAILED_ROUNDS is reached.
async function respondToStaleClose(ctx, { actionId, response, pending, txHash }) {
  const { ch, store, alert, cli, rpc } = ctx;
  const order = response === 'cancel' ? ['cancel', 'replace'] : ['replace', 'cancel'];
  const previous = deferredStaleClose(store);
  const again = previous && previous.actionId === actionId ? previous : null;
  const replace = (requireLatest) => cli.run(ch.id, ch.workDir, ['close', ch.manager, rpc], {
    CLOSE_SV: ch.verifier || '',
    CLOSE_SKIP_REQUEST: '1',
    ...(requireLatest ? { CLOSE_REQUIRE_LATEST_HEAD: '1' } : {}),
  });
  const cancel = () => cli.run(ch.id, ch.workDir, ['cancel-close', ch.manager, rpc], { CANCEL_SV: ch.verifier || '' });
  const failures = [];
  let deferral = null;
  let cancelSpent = false;
  let notBackable = false;
  let done = null;

  for (const step of order) {
    if (done) break;
    if (step === 'replace') {
      try {
        await replace(true);
        done = 'replace';
      } catch (e) {
        if (closeHeadRefusal(e)) notBackable = true;
        else failures.push({ response: 'replace', error: String(e.stderr || e.message || e) });
      }
    } else {
      try {
        await cancel();
        done = 'cancel';
      } catch (e) {
        const refusal = closeTimingRefusal(e);
        if (refusal && refusal.code === 'CancelTooEarly' && refusal.retryAt !== null) deferral = refusal;
        else if (refusal && (refusal.code === 'CloseAlreadyCancelledOnce' || refusal.code === 'CancelCloseReplay')) cancelSpent = true;
        else failures.push({ response: 'cancel', error: String(e.stderr || e.message || e) });
      }
    }
  }
  if (cancelSpent) {
    await alert.raise('attack', ch.id, 'STALE_CLOSE_CANCEL_SPENT',
      'the pending stale close was already cancelled once and can never be cancelled again (CloseAlreadyCancelledOnce); ' +
      'the only answer left is replacing it with our newest backable head',
      { pendingDigest: pending.closeIntentDigest, latestHeadBackable: !notBackable, replaced: done === 'replace' });
    if (!done) {
      try {
        await replace(false);
        done = 'replace';
      } catch (e) {
        failures.push({ response: 'replace', error: String(e.stderr || e.message || e) });
      }
    }
  }

  if (done) {
    if (done === 'cancel') ctx.sm.signal(SIGNALS.CANCELLED);
    if (deferredStaleClose(store)) store.set(STALE_CLOSE_DEFERRED_KEY, null);
    store.completeAction(actionId, 'ok');
    return { done };
  }

  store.releaseAction(actionId);
  const record = {
    actionId, response, closeIntentDigest: pending.closeIntentDigest || null, txHash: txHash || null,
    deferredAt: nowSecs(), failedRounds: again ? Number(again.failedRounds) || 0 : 0,
  };
  if (deferral) {
    // The cancel proof is saved; it is submitted at the time the Manager named. A resume that is
    // refused once more (wall clock ahead of L1 time) waits a minimum interval.
    const retryAt = again && again.notBefore === deferral.retryAt
      ? Math.max(deferral.retryAt, nowSecs() + MIN_STALE_CLOSE_REDEFER_SECS)
      : deferral.retryAt;
    store.set(STALE_CLOSE_DEFERRED_KEY, { ...record, notBefore: deferral.retryAt, retryAt });
    if (!again || again.notBefore !== deferral.retryAt) {
      await alert.raise('warn', ch.id, 'STALE_CLOSE_CANCEL_DEFERRED',
        `the Manager admits a cancel of the stale close only from L1 time ${deferral.retryAt} (CancelTooEarly); ` +
        'the cancel proof is saved and is submitted then. A newer BACKED head can replace the stale close before that',
        { retryAt: deferral.retryAt, pendingDigest: pending.closeIntentDigest, latestHeadBackable: !notBackable });
    }
    return { deferredUntil: retryAt };
  }

  const failedRounds = record.failedRounds + 1;
  const exhausted = failedRounds >= MAX_STALE_CLOSE_FAILED_ROUNDS;
  const retryAt = nowSecs() + staleCloseRetryDelaySecs(failedRounds);
  store.set(STALE_CLOSE_DEFERRED_KEY, exhausted ? null : { ...record, failedRounds, notBefore: null, retryAt });
  await alert.raise('attack', ch.id, exhausted ? 'STALE_CLOSE_RESPONSE_EXHAUSTED' : 'STALE_CLOSE_RESPONSE_FAILED',
    failures.map((f) => `${f.response}: ${f.error}`).join(' | ')
      || (notBackable ? 'our newest head is not backable and no cancel was possible' : 'no response was possible'),
    { response, failedRounds, retryAt: exhausted ? null : retryAt, latestHeadBackable: !notBackable,
      cancelSpent, pendingDigest: pending.closeIntentDigest });
  return { failed: true, retryAt: exhausted ? null : retryAt, failedRounds };
}

// Timer branch: resume a stale-close defense the Manager deferred, at the time it named. One
// attempt per due time. The pending close is read again from the chain first: if it was replaced,
// cancelled or finalized meanwhile, or our head is no longer newer, the deferral is dropped (a
// new CloseSubmitted is defended by its own event).
async function resumeDeferredStaleClose(event, ctx) {
  const { ch, store, log, cli } = ctx;
  const deferred = deferredStaleClose(store);
  if (!deferred || nowSecs() < Number(deferred.retryAt)) return;
  const pending = await readOnChainPending(ctx, event);
  const ourHead = readHeadVersion(cli, ch);
  const samePending = pending && String(pending.closeIntentDigest || '').toLowerCase() === String(deferred.closeIntentDigest || '').toLowerCase();
  if (!samePending || !ourHead || policy.compareVersion(ourHead, pending) <= 0) {
    store.set(STALE_CLOSE_DEFERRED_KEY, null);
    log.info({ event: 'STALE_CLOSE_DEFERRAL_DROPPED', channel: ch.id, closeIntentDigest: deferred.closeIntentDigest,
      reason: samePending ? 'our head is not newer any more' : 'that close is no longer pending' });
    return;
  }
  if (!store.claimAction(deferred.actionId, { retryPending: true })) return;
  try {
    const outcome = await respondToStaleClose(ctx, {
      actionId: deferred.actionId, response: deferred.response, pending, txHash: deferred.txHash,
    });
    log.info({ event: 'STALE_CLOSE_DEFERRED_RESUMED', channel: ch.id, closeIntentDigest: deferred.closeIntentDigest, outcome });
  } catch (e) {
    // respondToStaleClose does not throw for a failed response; this is an unexpected error
    // (store, alert sink). It must still not repeat every tick with a heavy CLI run behind it:
    // come back after the minimum re-defer interval.
    store.releaseAction(deferred.actionId);
    store.set(STALE_CLOSE_DEFERRED_KEY, { ...deferred, retryAt: nowSecs() + MIN_STALE_CLOSE_REDEFER_SECS });
    throw e;
  }
}

// PartialWithdrawalSubmitted not initiated by us: v1 cannot cancel a PW (A45 era-fence). Alert+record.
async function onPartialWithdrawalObserved(event, ctx) {
  const { ch, store, alert } = ctx;
  const initiated = store.findTicket((t) => t.type === 'partial_withdrawal' && t.status !== 'settle_done');
  if (initiated) return; // ours — normal
  await alert.raise('warn', ch.id, 'UNEXPECTED_PW_OBSERVED',
    'a partial withdrawal we did not initiate was submitted; A45 cancel unavailable (era-fence) — recording only',
    { txHash: event.txHash });
}

function readHeadVersion(cli, ch) {
  try {
    const snap = cli.readJson(ch.workDir, 'channel_snapshot.json');
    const st = snap.state || {};
    const version = wire.stateVersion(st);
    return { epoch: st.epoch || 0, stateVersion: version == null ? 0 : version };
  } catch (e) { return null; }
}

// The AUTHORITATIVE pending close as it actually is on-chain (NOT our own persisted intent).
// Production supplies getPendingClose and pins it to the finalized event block. A getter failure
// MUST escape so the chain watcher retries this block instead of advancing its durable cursor: an
// event payload describes the state immediately after that transaction, not necessarily the final
// state after a later replacement/cancel in the same block. Falling back to it can challenge the
// wrong close or permanently miss the actually pending one.
async function readOnChainPending(ctx, event) {
  if (typeof ctx.getPendingClose === 'function' && ctx.ch.manager) {
    const p = await ctx.getPendingClose(ctx.ch.manager, event && event.blockNumber);
    return p && p.active ? p : null;
  }
  throw new Error('authoritative getPendingClose reader is unavailable');
}

// The close_intent_digest of the close WE last authored (to tell "ours" from a foreign close).
function ourCloseIntentDigest(cli, ch) {
  try {
    const d = cli.readJson(ch.workDir, 'cancel_close.json');
    if (d && d.close_intent_digest) return d.close_intent_digest;
  } catch (e) { /* ignore */ }
  try {
    const d = cli.readJson(ch.workDir, 'close_intent.json');
    return d && d.close_intent_digest;
  } catch (e) { return null; }
}

module.exports = {
  driveCloseStep, drivePwFinalize, onCloseObserved, onCloseIntentObserved, onCloseCancelled,
  onCloseFinalized, onPartialWithdrawalObserved,
  proxyCloseClaim,
  readOnChainPending,
  resumeDeferredStaleClose, respondToStaleClose, closeTimingRefusal, closeHeadRefusal,
  STALE_CLOSE_DEFERRED_KEY, staleCloseRetryDelaySecs, MAX_STALE_CLOSE_FAILED_ROUNDS,
};
