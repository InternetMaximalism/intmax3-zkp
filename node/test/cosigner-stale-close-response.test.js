'use strict';
// hunt-2 T1-2 (daemon side) / J2-01 / S1 remedy 4a. The co-signer daemon's answer to a stale close
// it did NOT submit:
//   - default: replace when our newest head is backable, cancel when it is not;
//   - a response that fails falls back to the other one;
//   - a round in which nothing gets through returns normally (the chain watcher's cursor advances)
//     and is retried by the timer with a bounded backoff, never on every poll.
// The CLI and L1 are stubs: `cli.run` plays `channel_member`, `getPendingClose` plays the Manager.
const test = require('node:test');
const assert = require('node:assert/strict');
const close = require('../cosigner/branches/close');
const { makeRuntime } = require('../cosigner/loop');

const FOREIGN = `0x${'f0'.repeat(32)}`; // a close this host never authored
const cliError = (stderr) => Object.assign(new Error('Command failed: channel_member'), { stderr });
const NOT_BACKABLE = () => cliError(
  '[close] contracts dir: /x\nclose-head-refusal: {"code":"LatestHeadNotBackable","head":"0xaa","epoch":7,"stateVersion":13,"reason":"an inter-channel debit (H2 != 0) whose small block is not posted/finalized"}\nerror: [close] CLOSE_REQUIRE_LATEST_HEAD=1: not backable\n',
);
const DYING = () => cliError('error: read close_intent_full.json: No such file or directory (os error 2)\n');
const TOO_EARLY = (retryAt) => cliError(
  `close-timing-refusal: ${JSON.stringify({ code: 'CancelTooEarly', retryAt, observedAt: retryAt - 10, waitSecs: 10 })}\nerror: CancelTooEarly\n`,
);
const SPENT = () => cliError(
  'close-timing-refusal: {"code":"CloseAlreadyCancelledOnce","retryAt":null,"observedAt":null,"waitSecs":null}\nerror: spent\n',
);

function harness({ response, run }) {
  const signals = [], runs = [], alerts = [], logs = [], state = {}, actions = new Map();
  const ctx = {
    ch: { id: 7, workDir: '/tmp/channel-7', manager: '0xmanager', verifier: '0xverifier' },
    rpc: 'http://rpc.invalid',
    policy: response ? { staleCloseResponse: response } : {},
    sm: { signal: (signal) => signals.push(signal) },
    cli: {
      readJson(_workDir, file) {
        if (file === 'channel_snapshot.json') return { state: { epoch: 7, balanceState: { stateVersion: 13 } } };
        // No close of our own was ever written here: the pending close is foreign.
        throw new Error(`absent: ${file}`);
      },
      async run(_channel, _cwd, args, env) {
        const call = { command: args[0], env };
        runs.push(call);
        return run(call, runs.length);
      },
    },
    pending: { active: true, epoch: 7, stateVersion: 12, closeIntentDigest: FOREIGN },
    getPendingClose: async () => ctx.pending,
    store: {
      get: (key) => state[key],
      set: (key, value) => { state[key] = value; return value; },
      claimAction(id, options = {}) {
        if (actions.has(id)) return options.retryPending === true && actions.get(id) === 'pending';
        actions.set(id, 'pending'); return true;
      },
      completeAction(id, result) { actions.set(id, result); },
      releaseAction(id) { if (actions.get(id) === 'pending') actions.delete(id); },
    },
    alert: { async raise(...args) { alerts.push(args[2]); } },
    log: { info(entry) { logs.push(entry.event); }, error(entry) { logs.push(entry.event); } },
  };
  const commands = () => runs.map((call) => call.command);
  return { ctx, signals, runs, commands, alerts, logs, state, actions };
}
const EVENT = { blockNumber: 91, txHash: '0xforeign-close' };

test('default: a backable newer head REPLACES a foreign stale close; no cancel is spent', async () => {
  const h = harness({ run: () => {} });
  await close.onCloseIntentObserved(EVENT, h.ctx);
  assert.deepEqual(h.commands(), ['close']);
  assert.deepEqual(h.runs[0].env, { CLOSE_SV: '0xverifier', CLOSE_SKIP_REQUEST: '1', CLOSE_REQUIRE_LATEST_HEAD: '1' },
    'the newest head or nothing: never an older predecessor in its place');
  assert.deepEqual(h.signals, ['close_submitted'], 'a replacement is not a cancel');
  assert.deepEqual([...h.actions.values()], ['ok']);
  assert.deepEqual(h.alerts, ['STALE_CLOSE_DETECTED']);
});

test('default: a newer head that is NOT backable is answered with a cancel of the foreign close', async () => {
  const h = harness({ run: ({ command }) => { if (command === 'close') throw NOT_BACKABLE(); } });
  await close.onCloseIntentObserved(EVENT, h.ctx);
  assert.deepEqual(h.commands(), ['close', 'cancel-close']);
  assert.deepEqual(h.runs[1].env, { CANCEL_SV: '0xverifier' });
  assert.deepEqual(h.signals, ['close_submitted', 'cancelled']);
  assert.deepEqual([...h.actions.values()], ['ok']);
  assert.deepEqual(h.alerts, ['STALE_CLOSE_DETECTED'], 'not backable is a branch, not a failure');
  assert.equal(h.state.staleCloseDeferred, undefined);
});

test('a failing replace falls back to the cancel in the same round', async () => {
  const h = harness({ run: ({ command }) => { if (command === 'close') throw cliError('error: submitCloseIntent reverted'); } });
  await close.onCloseIntentObserved(EVENT, h.ctx);
  assert.deepEqual(h.commands(), ['close', 'cancel-close']);
  assert.deepEqual(h.signals, ['close_submitted', 'cancelled']);
  assert.deepEqual([...h.actions.values()], ['ok']);
});

test("configured 'cancel': a failing cancel falls back to the replace in the same round", async () => {
  const h = harness({ response: 'cancel', run: ({ command }) => { if (command === 'cancel-close') throw DYING(); } });
  await close.onCloseIntentObserved(EVENT, h.ctx);
  assert.deepEqual(h.commands(), ['cancel-close', 'close']);
  assert.deepEqual(h.signals, ['close_submitted'], 'replaced, not cancelled');
  assert.deepEqual([...h.actions.values()], ['ok']);
});

test('not backable and the cancel is too early: deferred to the named L1 time, then cancelled', async (t) => {
  const start = 1_700_000_000_000;
  t.mock.timers.enable({ apis: ['Date'], now: start });
  const notBefore = start / 1000 + 3600;
  let admit = false;
  const h = harness({ run: ({ command }) => {
    if (command === 'close') throw NOT_BACKABLE();
    if (!admit) throw TOO_EARLY(notBefore);
  } });
  await close.onCloseIntentObserved(EVENT, h.ctx);
  assert.equal(h.state.staleCloseDeferred.retryAt, notBefore);
  assert.equal(h.state.staleCloseDeferred.failedRounds, 0, 'a deferral is not a failure');
  assert.deepEqual(h.alerts, ['STALE_CLOSE_DETECTED', 'STALE_CLOSE_CANCEL_DEFERRED']);
  await close.resumeDeferredStaleClose({ source: 'timer' }, h.ctx);
  assert.equal(h.runs.length, 2, 'nothing runs before the time');
  admit = true;
  t.mock.timers.setTime(start + 3600_000);
  await close.resumeDeferredStaleClose({ source: 'timer' }, h.ctx);
  assert.deepEqual(h.commands(), ['close', 'cancel-close', 'close', 'cancel-close']);
  assert.deepEqual(h.signals, ['close_submitted', 'cancelled']);
  assert.equal(h.state.staleCloseDeferred, null);
});

test('while a cancel is deferred, a head that became backable replaces the close at the resume', async (t) => {
  const start = 1_700_000_000_000;
  t.mock.timers.enable({ apis: ['Date'], now: start });
  let backable = false;
  const h = harness({ run: ({ command }) => {
    if (command === 'close') { if (!backable) throw NOT_BACKABLE(); return; }
    throw TOO_EARLY(start / 1000 + 3600);
  } });
  await close.onCloseIntentObserved(EVENT, h.ctx);
  backable = true; // the withheld block posted and finalized meanwhile
  t.mock.timers.setTime(start + 3600_000);
  await close.resumeDeferredStaleClose({ source: 'timer' }, h.ctx);
  assert.deepEqual(h.commands(), ['close', 'cancel-close', 'close']);
  assert.deepEqual(h.signals, ['close_submitted'], 'replaced; the one cancel of that close was not spent');
  assert.equal(h.state.staleCloseDeferred, null);
});

test('a spent cancel leaves only a replacement, now by the newest BACKABLE head (predecessors allowed)', async () => {
  const h = harness({ run: ({ command, env }) => {
    if (command === 'cancel-close') throw SPENT();
    if (env.CLOSE_REQUIRE_LATEST_HEAD === '1') throw NOT_BACKABLE();
  } });
  await close.onCloseIntentObserved(EVENT, h.ctx);
  assert.deepEqual(h.commands(), ['close', 'cancel-close', 'close']);
  assert.equal(h.runs[2].env.CLOSE_REQUIRE_LATEST_HEAD, undefined, 'the last resort may close an older backable head');
  assert.ok(h.alerts.includes('STALE_CLOSE_CANCEL_SPENT'));
  assert.deepEqual([...h.actions.values()], ['ok']);
  assert.deepEqual(h.signals, ['close_submitted']);
});

test('J2-01: both responses dying does not reject; the timer retries with a bounded backoff', async (t) => {
  const start = 1_700_000_000_000;
  t.mock.timers.enable({ apis: ['Date'], now: start });
  let healthy = false;
  const h = harness({ run: ({ command }) => {
    if (healthy) { if (command === 'close') throw NOT_BACKABLE(); return; }
    throw DYING();
  } });

  // The chain handler RETURNS. Before the fix it rejected, the watcher stayed on this block and
  // ran the dying CLI again on every 4 s poll for the whole challenge period.
  assert.equal(await close.onCloseIntentObserved(EVENT, h.ctx), undefined);
  assert.deepEqual(h.commands(), ['close', 'cancel-close'], 'one round: each response once');
  assert.deepEqual(h.alerts, ['STALE_CLOSE_DETECTED', 'STALE_CLOSE_RESPONSE_FAILED']);
  assert.equal(h.state.staleCloseDeferred.failedRounds, 1);
  assert.equal(h.state.staleCloseDeferred.retryAt, start / 1000 + 60);
  assert.equal(h.actions.size, 0);

  // Timer ticks before the retry time run nothing.
  for (let i = 0; i < 50; i += 1) await close.resumeDeferredStaleClose({ source: 'timer' }, h.ctx);
  assert.equal(h.runs.length, 2, 'no CLI run between rounds');

  // Rounds 2..5 fail too: 120 s, 240 s, 480 s, then the 900 s cap.
  const delays = [];
  let now = start;
  for (let round = 2; round <= 6; round += 1) {
    now = h.state.staleCloseDeferred.retryAt * 1000;
    t.mock.timers.setTime(now);
    await close.resumeDeferredStaleClose({ source: 'timer' }, h.ctx);
    assert.equal(h.state.staleCloseDeferred.failedRounds, round);
    delays.push(h.state.staleCloseDeferred.retryAt - now / 1000);
  }
  assert.deepEqual(delays, [120, 240, 480, 900, 900]);
  assert.equal(h.runs.length, 12, 'two runs per round, six rounds');

  // The cause goes away: the next round answers the close.
  healthy = true;
  t.mock.timers.setTime(h.state.staleCloseDeferred.retryAt * 1000);
  await close.resumeDeferredStaleClose({ source: 'timer' }, h.ctx);
  assert.deepEqual(h.signals, ['close_submitted', 'cancelled']);
  assert.equal(h.state.staleCloseDeferred, null);
  assert.deepEqual([...h.actions.values()], ['ok']);
});

test('retries stop when the close is no longer pending, and at the hard bound', async (t) => {
  const start = 1_700_000_000_000;
  t.mock.timers.enable({ apis: ['Date'], now: start });
  const h = harness({ run: () => { throw DYING(); } });
  await close.onCloseIntentObserved(EVENT, h.ctx);
  h.ctx.pending = { active: false };
  t.mock.timers.setTime(start + 60_000);
  await close.resumeDeferredStaleClose({ source: 'timer' }, h.ctx);
  assert.equal(h.state.staleCloseDeferred, null);
  assert.equal(h.runs.length, 2);
  assert.ok(h.logs.includes('STALE_CLOSE_DEFERRAL_DROPPED'));

  // Hard bound: the round that reaches it clears the retry and raises the terminal alert.
  const g = harness({ run: () => { throw DYING(); } });
  g.state.staleCloseDeferred = {
    actionId: 'stale-close:replace:x:y', response: 'replace', closeIntentDigest: FOREIGN, txHash: '0x1',
    failedRounds: close.MAX_STALE_CLOSE_FAILED_ROUNDS - 1, retryAt: 0,
  };
  await close.resumeDeferredStaleClose({ source: 'timer' }, g.ctx);
  assert.equal(g.state.staleCloseDeferred, null, 'no further retry is scheduled');
  assert.deepEqual(g.alerts, ['STALE_CLOSE_RESPONSE_EXHAUSTED']);
  assert.equal(close.staleCloseRetryDelaySecs(1), 60);
  assert.equal(close.staleCloseRetryDelaySecs(1000), 900);
});

test('through the runtime: a dying CLI on CloseSubmitted does not reject the chain dispatch', async () => {
  const h = harness({ run: () => { throw DYING(); } });
  const sm = { node: 'ACTIVE' };
  const store = {
    ...h.ctx.store,
    get: (key) => (key === 'smNode' ? sm.node : h.state[key]),
    setSmNode(node) { sm.node = node; },
    findTicket() { return null; },
  };
  const runtime = makeRuntime(h.ctx.ch, {
    cli: h.ctx.cli, api: {}, wallet: {}, store,
    log: { info() {}, debug() {}, error() {}, warn() {} },
    alert: h.ctx.alert, policyCfg: {}, rpc: h.ctx.rpc,
    getPendingClose: h.ctx.getPendingClose,
  });
  // A watcher advances its cursor only when dispatch resolves.
  await runtime.dispatch({ source: 'chain', kind: 'CloseSubmitted', blockNumber: 91, txHash: '0xforeign-close', args: {} });
  assert.deepEqual(h.commands(), ['close', 'cancel-close']);
  assert.ok(h.alerts.includes('STALE_CLOSE_RESPONSE_FAILED'));
  assert.equal(h.state.staleCloseDeferred.failedRounds, 1);
});

// ── hunt-2 T1-1 L1 rule: CloseBackingNotCurrent on finalize = replace, do not retry ─────────────
const BACKING_NOT_CURRENT = () => cliError(
  'close-timing-refusal: {"code":"CloseBackingNotCurrent","retryAt":null,"observedAt":null,"waitSecs":null}\nerror: finalizeCloseGuarded not sent: CloseBackingNotCurrent()\n',
);
const SETTLE = { source: 'timer', kind: 'settle_due', step: 'finalize', closeIntentDigest: FOREIGN };

test('CloseBackingNotCurrent on finalize: the finalizer is not retried; our newer head replaces the close', async () => {
  const h = harness({ run: ({ command }) => { if (command === 'settle') throw BACKING_NOT_CURRENT(); } });
  const outcome = await close.driveCloseStep(SETTLE, h.ctx);
  assert.deepEqual(h.commands(), ['settle', 'close'], 'one finalizer attempt, then the replacement');
  assert.equal(h.runs[1].env.CLOSE_SKIP_REQUEST, '1');
  assert.deepEqual(outcome.outcome, { done: 'replace' });
  assert.ok(h.alerts.includes('CLOSE_BACKING_NOT_CURRENT'));
  // The timer keeps emitting settle_due while the ticket says finalizable: nothing runs again.
  for (let i = 0; i < 5; i += 1) await close.driveCloseStep(SETTLE, h.ctx);
  assert.deepEqual(h.commands(), ['settle', 'close']);
  assert.deepEqual(h.signals, [], 'a replacement is not a cancel');
});

test('CloseBackingNotCurrent with no newer signed head here: alert, no retry, nothing signed', async () => {
  const h = harness({ run: ({ command }) => { if (command === 'settle') throw BACKING_NOT_CURRENT(); } });
  h.ctx.pending = { active: true, epoch: 7, stateVersion: 13, closeIntentDigest: FOREIGN }; // == our head
  const outcome = await close.driveCloseStep(SETTLE, h.ctx);
  assert.deepEqual(outcome, { finalize: 'backing-not-current', replaced: false });
  assert.deepEqual(h.commands(), ['settle']);
  await close.driveCloseStep(SETTLE, h.ctx);
  assert.deepEqual(h.commands(), ['settle'], 'not retried');
  assert.deepEqual(h.alerts, ['CLOSE_BACKING_NOT_CURRENT']);
});

test('any other finalize failure is still thrown for the timer to retry', async () => {
  const h = harness({ run: () => { throw cliError('error: ChallengePeriodNotElapsed'); } });
  await assert.rejects(close.driveCloseStep(SETTLE, h.ctx), /channel_member/);
  await assert.rejects(close.driveCloseStep(SETTLE, h.ctx), /channel_member/);
  assert.ok(h.logs.includes('CLOSE_FINALIZE_FAILED'));
  assert.deepEqual(h.commands(), ['settle', 'settle']);
});

test('a replacement is never refused locally for the pending deadline: the Manager decides', async () => {
  // The pending close is long past its challenge deadline and stale; the daemon still sends the
  // replacement (the Manager admits it at any time for a close whose backing is not current).
  const h = harness({ run: () => {} });
  h.ctx.pending = { active: true, epoch: 7, stateVersion: 12, closeIntentDigest: FOREIGN, challengeDeadline: 1 };
  await close.onCloseIntentObserved(EVENT, h.ctx);
  assert.deepEqual(h.commands(), ['close']);
});

// hunt-3 (FIX_R2 item 6): `cancel-close` refuses, before proving, a cancel the Manager already
// consumed (`CancelCloseReplay`). It is final for that close, like `CloseAlreadyCancelledOnce`.
test('CancelCloseReplay ends the cancel lane like a spent cancel: only a replacement is left', async () => {
  const REPLAY = () => cliError('close-timing-refusal: {"code":"CancelCloseReplay","retryAt":null,"observedAt":null,"waitSecs":null}\nerror: replay\n');
  const h = harness({ run: ({ command, env }) => {
    if (command === 'cancel-close') throw REPLAY();
    if (env.CLOSE_REQUIRE_LATEST_HEAD === '1') throw NOT_BACKABLE();
  } });
  await close.onCloseIntentObserved(EVENT, h.ctx);
  assert.deepEqual(h.commands(), ['close', 'cancel-close', 'close']);
  assert.equal(h.runs[2].env.CLOSE_REQUIRE_LATEST_HEAD, undefined);
  assert.ok(h.alerts.includes('STALE_CLOSE_CANCEL_SPENT'));
  // The relay/API helper reports it as a timing refusal with no retry time (409, not a 500).
  const refusal = require('../../api/lib/close-timing').closeTimingRefusal(REPLAY());
  assert.deepEqual([refusal.code, refusal.retryAt], ['CancelCloseReplay', null]);
});
