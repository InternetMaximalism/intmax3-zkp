'use strict';
// Delegate-side cancel of a FOREIGN stale close (hunt-2 T1-2, S1 claim 2 / remedy 4a, E4-4).
//
// A delegate holds every head it accepted with the complete N-of-N co-signature set. When another
// party freezes the channel and submits a close on an OLDER head, the delegate's answer depends on
// one question:
//   - its newest head is backable on L1  -> replace the stale close with it. That is the public
//     close publisher's job (exit.js `attemptPublicClosePublication`); this module does nothing;
//   - its newest head is NOT backable (the block that carries it is not posted/finalized, which
//     is exactly what a freeze ahead of a pending block produces) -> `cancelClose`. The cancel
//     revives the newest head and opens the thaw in which the withheld block can post.
// Before this module the delegate stack had no cancel sender at all: it could only watch the
// older head finalize.
//
// The sender is the same CLI command the co-signer daemon uses, `channel_member cancel-close`, in
// its detached mode: `CANCEL_SIGNED_HEAD=<snapshot file>` names the delegate's archived signed
// snapshot as the revived head. The command reads the pending close from L1, verifies the head's
// signatures and member set against the Manager, proves, and submits. `cancelClose` is
// permissionless and moves no funds.
//
// Failure handling is bounded and never throws into the recovery tick: `CancelTooEarly` waits for
// the L1 time the Manager names, `CloseAlreadyCancelledOnce` is final for that close, anything
// else backs off 60 s .. 15 min.

const path = require('path');
const fs = require('fs');

const STALE_CLOSE_CANCEL_KEY = 'staleCloseCancel';
const RETRY_BASE_SECS = 60;
const RETRY_MAX_SECS = 900;
const MIN_REDEFER_SECS = 30;
const PROBE_INTERVAL_SECS = 60;
const CLOSE_TIMING_REFUSAL_RE = /close-timing-refusal: (\{[^\n]*\})/;

// The one readiness failure that means "this head cannot be closed on L1 YET": its backing root /
// anchor is not a finalized rollup root (public_close_publisher: "close roots/anchor are not
// finalized: ..."). Every other failure (RPC error, a durable head that moved during the read,
// ChannelThawing, a malformed answer) says nothing about the head and must NOT be treated as
// "not backable" (S1 remedy 4b, E4-4b).
const NOT_BACKABLE_RE = /not finalized/i;
function isHeadNotBackableYet(error) {
  const text = [error && error.message, error && error.stderr, error && error.cause && error.cause.message]
    .filter(Boolean).map(String).join('\n');
  return NOT_BACKABLE_RE.test(text);
}

function closeTimingRefusal(error) {
  const text = [error && error.stderr, error && error.stdout, error && error.message].filter(Boolean).map(String).join('\n');
  const match = CLOSE_TIMING_REFUSAL_RE.exec(text);
  if (!match) return null;
  let refusal;
  try { refusal = JSON.parse(match[1]); } catch (_) { return null; }
  if (!refusal || !['CancelTooEarly', 'CloseAlreadyCancelledOnce', 'CancelCloseReplay', 'ChannelThawing'].includes(refusal.code)) return null;
  const retryAt = Number.isSafeInteger(refusal.retryAt) && refusal.retryAt >= 0 ? refusal.retryAt : null;
  return { code: refusal.code, retryAt };
}

function retryDelaySecs(attempts) {
  const exponent = Math.min(Math.max(Number(attempts) || 1, 1) - 1, 10);
  return Math.min(RETRY_BASE_SECS * (2 ** exponent), RETRY_MAX_SECS);
}

const nowSecs = () => Math.floor(Date.now() / 1000);
const lower = (value) => String(value || '').toLowerCase();

function position(epoch, stateVersion) {
  try { return { epoch: BigInt(epoch == null ? 0 : epoch), version: BigInt(stateVersion == null ? 0 : stateVersion) }; }
  catch (_) { return null; }
}
function newer(a, b) {
  return a.epoch > b.epoch || (a.epoch === b.epoch && a.version > b.version);
}

// The sender. `cli` is node/common/cli.js `makeCli(...)`; `workDir` is a directory the CLI may
// write its proof artifacts and Falcon aggregate cache into (it needs no co-signer state).
//
// `account` is the Foundry keystore selector the CLI signs the cancel with (INTMAX_L1_ACCOUNT).
// It must not be an account whose nonces another journal owns (`reservedAccounts`: the public
// close publisher's): a transaction signed outside that journal would race its raw WAL.
function makeDelegateCancelSender({ cli, workDir, rpc, verifier = '', account = '', reservedAccounts = [] }) {
  if (!cli || typeof cli.run !== 'function') throw new Error('delegate cancel sender needs the channel_member CLI wrapper');
  const directory = path.resolve(String(workDir || ''));
  if (!workDir) throw new Error('delegate cancel sender needs a work directory');
  if (!rpc) throw new Error('delegate cancel sender needs the RPC URL');
  const selector = String(account || '').trim();
  if (selector && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(selector)) {
    throw new Error('delegate cancel sender account must be a Foundry keystore selector');
  }
  if (selector && reservedAccounts.filter(Boolean).map((value) => String(value).trim()).includes(selector)) {
    throw new Error('delegate cancel sender account must differ from the public-close publisher account (separate nonce lanes)');
  }
  return {
    workDir: directory,
    async cancel({ channelId, manager, snapshotFile }) {
      if (!path.isAbsolute(String(snapshotFile || ''))) throw new Error('signed snapshot path must be absolute');
      fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
      return cli.run(channelId, directory, ['cancel-close', manager, rpc], {
        CANCEL_SV: verifier || '',
        CANCEL_SIGNED_HEAD: snapshotFile,
        ...(selector ? { INTMAX_L1_ACCOUNT: selector } : {}),
      });
    },
  };
}

// One attempt per recovery tick at most. Returns { cancelled: true } when the cancel transaction
// was accepted, otherwise { cancelled: false, reason }. Never throws.
async function attemptStaleCloseCancel(ctx, reconciled) {
  const { ch, store, log, alert, cancelSender, snapshotVault, backingVault, publicClosePublisher } = ctx;
  const skip = (reason) => ({ cancelled: false, reason });
  const chain = reconciled && reconciled.chain;
  if (!chain || chain.status !== 1 || !chain.pending || !chain.pending.active) return skip('no pending close');
  const pending = chain.pending;
  const head = store.get('acceptedHead');
  if (!head || typeof head.digest !== 'string') return skip('no accepted head');
  const pendingAt = position(
    pending.epochExact == null ? pending.epoch : pending.epochExact,
    pending.stateVersionExact == null ? pending.stateVersion : pending.stateVersionExact,
  );
  const headAt = position(head.epoch, head.stateVersion);
  if (!pendingAt || !headAt || !newer(headAt, pendingAt)) return skip('our head is not newer than the pending close');

  // Not foreign: the close of the head this delegate's own publisher is pinned to (including a
  // predecessor it chose itself). Cancelling one's own close would only loop.
  const pinned = store.get('publicClosePublication');
  if (pinned && typeof pinned.acceptedHeadDigest === 'string' && snapshotVault && typeof snapshotVault.load === 'function') {
    let pinnedSnapshot = null;
    try { pinnedSnapshot = snapshotVault.load(pinned.acceptedHeadDigest); } catch (_) { pinnedSnapshot = null; }
    const state = pinnedSnapshot && pinnedSnapshot.state;
    const version = state && (state.balanceState || state.balance_state || {});
    const pinnedAt = state && position(state.epoch, version.stateVersion == null ? version.state_version : version.stateVersion);
    if (pinnedAt && pinnedAt.epoch === pendingAt.epoch && pinnedAt.version === pendingAt.version) {
      return skip('the pending close is the head our own publisher is pinned to');
    }
  }

  const digest = lower(pending.closeIntentDigest);
  const record = store.get(STALE_CLOSE_CANCEL_KEY);
  const same = record && lower(record.closeIntentDigest) === digest && lower(record.headDigest) === lower(head.digest);
  if (same && record.status === 'spent') return skip('that close already had its one cancel');
  if (same && record.status === 'sent') return skip('cancel already sent; waiting for the chain');

  if (!cancelSender || typeof cancelSender.cancel !== 'function') {
    if (!(same && record.status === 'unconfigured')) {
      store.set(STALE_CLOSE_CANCEL_KEY, { closeIntentDigest: digest, headDigest: lower(head.digest), status: 'unconfigured' });
      await alert.raise('attack', ch.id, 'STALE_CLOSE_NO_CANCEL_SENDER',
        'a close on an older head is pending and no cancel sender is configured (config.cancelClose); '
        + 'if our newest head is not backable this delegate cannot answer it',
        { pendingDigest: digest, headDigest: lower(head.digest) });
    }
    return skip('no cancel sender configured');
  }
  if (same && record.retryAt != null && nowSecs() < Number(record.retryAt)) return skip('waiting for the retry time');

  // Backable -> replace (the publisher). Not backable -> cancel. Anything else -> neither, yet.
  if (!publicClosePublisher || typeof publicClosePublisher.checkReadiness !== 'function') return skip('no readiness check');
  // The readiness check is a native process with dozens of L1 reads: at most one per
  // PROBE_INTERVAL_SECS while its answer is "backable" or "undetermined".
  const probed = (status) => store.set(STALE_CLOSE_CANCEL_KEY, {
    closeIntentDigest: digest, headDigest: lower(head.digest), status,
    attempts: same ? Number(record.attempts) || 0 : 0, retryAt: nowSecs() + PROBE_INTERVAL_SECS,
  });
  try {
    await publicClosePublisher.checkReadiness({ acceptedHead: head, snapshotVault, backingVault });
    probed('backable');
    return skip('our newest head is backable: the publisher replaces the stale close');
  } catch (error) {
    if (!isHeadNotBackableYet(error)) {
      probed('undetermined');
      return skip(`readiness is undetermined: ${String((error && error.message) || error)}`);
    }
  }

  let snapshotFile = null;
  try {
    if (snapshotVault && typeof snapshotVault.fileFor === 'function' && snapshotVault.load(head.digest)) {
      snapshotFile = snapshotVault.fileFor(head.digest);
    }
  } catch (_) { snapshotFile = null; }
  if (!snapshotFile) return skip('the signed snapshot of our newest head is not archived');

  const attempts = same ? Number(record.attempts) || 0 : 0;
  const base = { closeIntentDigest: digest, headDigest: lower(head.digest) };
  try {
    await cancelSender.cancel({ channelId: ch.id, manager: ch.manager, snapshotFile });
    store.set(STALE_CLOSE_CANCEL_KEY, { ...base, status: 'sent', attempts: attempts + 1, sentAt: nowSecs() });
    await alert.raise('warn', ch.id, 'STALE_CLOSE_CANCELLED',
      'cancelled a close on an older head with our newest co-signed head (not backable on L1 yet); '
      + 'the channel is Active again and thawing so the withheld block can post',
      { pendingDigest: digest, headDigest: lower(head.digest) });
    log.info({ event: 'STALE_CLOSE_CANCEL_SENT', channel: ch.id, closeIntentDigest: digest, headDigest: lower(head.digest) });
    return { cancelled: true };
  } catch (error) {
    const refusal = closeTimingRefusal(error);
    if (refusal && (refusal.code === 'CloseAlreadyCancelledOnce' || refusal.code === 'CancelCloseReplay')) {
      store.set(STALE_CLOSE_CANCEL_KEY, { ...base, status: 'spent', attempts: attempts + 1 });
      await alert.raise('attack', ch.id, 'STALE_CLOSE_CANCEL_SPENT',
        'the pending stale close was already cancelled once and can never be cancelled again; '
        + 'only a replacement by a backable head can answer it',
        { pendingDigest: digest });
      return skip('CloseAlreadyCancelledOnce');
    }
    if (refusal && refusal.code === 'CancelTooEarly' && refusal.retryAt !== null) {
      const again = same && record.notBefore === refusal.retryAt;
      const retryAt = again ? Math.max(refusal.retryAt, nowSecs() + MIN_REDEFER_SECS) : refusal.retryAt;
      store.set(STALE_CLOSE_CANCEL_KEY, { ...base, status: 'deferred', attempts, notBefore: refusal.retryAt, retryAt });
      if (!again) {
        await alert.raise('warn', ch.id, 'STALE_CLOSE_CANCEL_DEFERRED',
          `the Manager admits a cancel of the stale close only from L1 time ${refusal.retryAt} (CancelTooEarly); the proof is saved`,
          { retryAt: refusal.retryAt, pendingDigest: digest });
      }
      return skip('CancelTooEarly');
    }
    const failed = attempts + 1;
    const retryAt = nowSecs() + retryDelaySecs(failed);
    store.set(STALE_CLOSE_CANCEL_KEY, { ...base, status: 'failed', attempts: failed, retryAt });
    await alert.raise('attack', ch.id, 'STALE_CLOSE_CANCEL_FAILED',
      String((error && (error.stderr || error.message)) || error),
      { pendingDigest: digest, attempts: failed, retryAt });
    return skip('cancel failed');
  }
}

module.exports = {
  STALE_CLOSE_CANCEL_KEY,
  isHeadNotBackableYet,
  closeTimingRefusal,
  retryDelaySecs,
  makeDelegateCancelSender,
  attemptStaleCloseCancel,
};
