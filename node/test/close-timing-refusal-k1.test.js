'use strict';
// Immunefi #105667 / #104920 / #104992 (fix agent K1): ChannelSettlementManager refuses a
// requestClose inside the thaw that follows a cancel (ChannelThawing(thawUntil)), a cancel before
// the era's first intent is min(3600 s, challengePeriod / 2) old (CancelTooEarly(notBefore)), and
// a second cancel of one close (CloseAlreadyCancelledOnce()). `channel_member` checks them before
// signing and prints `close-timing-refusal: {json}`. The clients must turn that into a precise,
// actionable answer and must not busy-retry: wait until the named time, or never retry.
const test = require('node:test');
const assert = require('node:assert/strict');
const Module = require('module');
const close = require('../cosigner/branches/close');

const MANAGER = '0x2222222222222222222222222222222222222222';
const DIGEST = `0x${'22'.repeat(32)}`;
function cliFailure(refusal, message) {
  const error = new Error('Command failed: channel_member');
  error.stderr = `[cancel-close] banner\nclose-timing-refusal: ${JSON.stringify(refusal)}\nerror: ${message}\n`;
  return error;
}
const TOO_EARLY = (retryAt) => cliFailure(
  { code: 'CancelTooEarly', retryAt, observedAt: retryAt - 3500, waitSecs: 3500 },
  `cancelClose not sent: CancelTooEarly(${retryAt}): the pending close cannot be cancelled before L1 time ${retryAt}`,
);
const SPENT = () => cliFailure(
  { code: 'CloseAlreadyCancelledOnce', retryAt: null, observedAt: null, waitSecs: null },
  'cancelClose not sent: CloseAlreadyCancelledOnce(): the pending close has already been cancelled once',
);
const THAWING = (retryAt) => cliFailure(
  { code: 'ChannelThawing', retryAt, observedAt: retryAt - 21600, waitSecs: 21600 },
  `requestClose not sent: ChannelThawing(${retryAt}): no close can be requested before L1 time ${retryAt}`,
);

// ── api/routes/close.js ─────────────────────────────────────────────────────────────────────
function loadRouter(cliImpl) {
  const handlers = new Map();
  const original = Module._load;
  Module._load = function patched(request, parent, ...rest) {
    if (request === 'express') return { Router: () => ({ post(route, handler) { handlers.set(route, handler); } }) };
    if (request === '../lib/cli') {
      return { cli: cliImpl, wc() {}, RPC: 'http://rpc.invalid', rollupOf() {}, readJson() {}, chainId: () => 31337, DEVNET_CHAIN_ID: 31337 };
    }
    if (request === '../lib/lock') return { withLock: (_ch, fn) => Promise.resolve().then(fn) };
    if (request === '../lib/tickets') return { findActiveTicket() { return null; }, upsertTicket() {} };
    return original.call(this, request, parent, ...rest);
  };
  const routerPath = require.resolve('../../api/routes/close.js');
  delete require.cache[routerPath];
  let router;
  try { router = require(routerPath); } finally { Module._load = original; delete require.cache[routerPath]; }
  return {
    router,
    async invoke(route, body) {
      const res = { statusCode: 200, body: null, headers: {},
        status(code) { this.statusCode = code; return this; },
        set(name, value) { this.headers[name] = value; return this; },
        json(payload) { this.body = payload; return this; } };
      handlers.get(route)({ params: { ch: '7' }, body }, res);
      for (let i = 0; i < 4; i += 1) await new Promise((resolve) => setImmediate(resolve));
      return res;
    },
  };
}

test('close routes answer a timing refusal with 409, the code and the time to come back at', async () => {
  const silenced = console.error; console.error = () => {};
  try {
    let failure = TOO_EARLY(1_700_003_600);
    const api = loadRouter(() => { throw failure; });
    const early = await api.invoke('/cancel', { manager: MANAGER });
    assert.equal(early.statusCode, 409);
    assert.deepEqual(
      { code: early.body.code, retryAt: early.body.retryAt, observedAt: early.body.observedAt, waitSecs: early.body.waitSecs },
      { code: 'CancelTooEarly', retryAt: 1_700_003_600, observedAt: 1_700_000_100, waitSecs: 3500 },
    );
    assert.match(early.body.error, /CancelTooEarly\(1700003600\)/);
    assert.equal(early.headers['Retry-After'], '3500');

    failure = SPENT();
    const spent = await api.invoke('/cancel', { manager: MANAGER });
    assert.equal(spent.statusCode, 409);
    assert.equal(spent.body.code, 'CloseAlreadyCancelledOnce');
    assert.equal(spent.body.retryAt, null, 'a second cancel is never admitted: nothing to wait for');
    assert.equal(spent.headers['Retry-After'], undefined);

    failure = THAWING(1_700_021_600);
    const thawing = await api.invoke('/request', { manager: MANAGER });
    assert.equal(thawing.statusCode, 409);
    assert.equal(thawing.body.code, 'ChannelThawing');
    assert.equal(thawing.body.retryAt, 1_700_021_600);

    // Anything else stays the generic failure it was; an unknown code is not trusted.
    failure = Object.assign(new Error('boom'), { stderr: 'error: forge cancelClose step failed' });
    assert.equal((await api.invoke('/cancel', { manager: MANAGER })).statusCode, 500);
    failure = cliFailure({ code: 'SomethingElse', retryAt: 5 }, 'x');
    assert.equal((await api.invoke('/cancel', { manager: MANAGER })).statusCode, 500);
    assert.equal(api.router.closeTimingRefusal(new Error('close-timing-refusal: {not json}')), null);
  } finally { console.error = silenced; }
});

// ── node/cosigner/branches/close.js ─────────────────────────────────────────────────────────
function harness({ response = 'cancel', run }) {
  const signals = [], runs = [], alerts = [], logs = [], state = {}, actions = new Map();
  const ctx = {
    ch: { id: 7, workDir: '/tmp/channel-7', manager: '0xmanager', verifier: '0xverifier' },
    rpc: 'http://rpc.invalid',
    policy: { staleCloseResponse: response },
    sm: { signal: (signal) => signals.push(signal) },
    cli: {
      readJson(_workDir, file) {
        if (file === 'channel_snapshot.json') return { state: { epoch: 7, balanceState: { stateVersion: 13 } } };
        if (file === 'cancel_close.json') throw new Error('absent');
        if (file === 'close_intent.json') return { close_intent_digest: DIGEST };
        throw new Error(`unexpected read: ${file}`);
      },
      async run(...args) { runs.push(args[2][0]); return run(args[2][0], runs.length); },
    },
    pending: { active: true, epoch: 7, stateVersion: 12, closeIntentDigest: DIGEST },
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
    log: { info(entry) { logs.push(entry.event); } },
  };
  return { ctx, signals, runs, alerts, logs, state, actions };
}
const EVENT = { blockNumber: 91, txHash: '0xstale' };
// hunt-2 T1-2: every round also asks whether our newest head can REPLACE the stale close. In the
// cancel scenarios below it cannot (its block is not posted), which the CLI reports before proving.
const NOT_BACKABLE = () => Object.assign(new Error('Command failed: channel_member'), {
  stderr: 'close-head-refusal: {"code":"LatestHeadNotBackable","head":"0x00","epoch":7,"stateVersion":13,"reason":"an inter-channel debit"}\nerror: not backable\n',
});
const cancels = (h) => h.runs.filter((command) => command === 'cancel-close');

test('a cancel the Manager defers is not retried by the chain watcher: it resumes once, at the named time', async (t) => {
  const start = 1_700_000_000_000;
  t.mock.timers.enable({ apis: ['Date'], now: start });
  const notBefore = start / 1000 + 3600;
  let admit = false;
  const h = harness({ response: 'cancel', run: (command) => {
    if (command === 'close') throw NOT_BACKABLE();
    if (command === 'cancel-close' && !admit) throw TOO_EARLY(notBefore);
  } });

  // The handler returns normally: a throw would wedge the watcher cursor and re-run the heavy CLI
  // on every poll for an hour.
  await close.onCloseIntentObserved(EVENT, h.ctx);
  assert.deepEqual(h.runs, ['cancel-close', 'close'], 'cancel deferred, then the (refused, proof-free) replace check');
  assert.equal(h.state.staleCloseDeferred.retryAt, notBefore);
  assert.equal(h.state.staleCloseDeferred.closeIntentDigest, DIGEST);
  assert.deepEqual(h.alerts, ['STALE_CLOSE_DETECTED', 'STALE_CLOSE_CANCEL_DEFERRED']);
  assert.deepEqual(h.signals, ['close_submitted'], 'nothing was cancelled yet');
  assert.equal(h.actions.size, 0, 'the action is released for the resume');

  // Timer ticks before the time do nothing at all.
  for (let i = 0; i < 5; i += 1) await close.resumeDeferredStaleClose({ source: 'timer' }, h.ctx);
  t.mock.timers.setTime(start + 3599_000);
  await close.resumeDeferredStaleClose({ source: 'timer' }, h.ctx);
  assert.equal(h.runs.length, 2, 'no CLI run before notBefore');

  // At the time, but L1 time still trails the wall clock: refused once more, re-deferred by a
  // minimum interval instead of re-running on every tick.
  t.mock.timers.setTime(start + 3600_000);
  await close.resumeDeferredStaleClose({ source: 'timer' }, h.ctx);
  assert.deepEqual(cancels(h), ['cancel-close', 'cancel-close']);
  assert.equal(h.state.staleCloseDeferred.retryAt, notBefore + 30);
  await close.resumeDeferredStaleClose({ source: 'timer' }, h.ctx);
  assert.equal(cancels(h).length, 2);
  assert.deepEqual(h.alerts, ['STALE_CLOSE_DETECTED', 'STALE_CLOSE_CANCEL_DEFERRED'], 'one deferral alert');

  // Admitted: the saved proof is submitted, the deferral is cleared, the state machine advances.
  admit = true;
  t.mock.timers.setTime(start + 3630_000);
  await close.resumeDeferredStaleClose({ source: 'timer' }, h.ctx);
  assert.deepEqual(cancels(h), ['cancel-close', 'cancel-close', 'cancel-close']);
  assert.equal(h.state.staleCloseDeferred, null);
  assert.deepEqual(h.signals, ['close_submitted', 'cancelled']);
  assert.deepEqual([...h.actions.values()], ['ok']);
  const runsWhenDone = h.runs.length;
  await close.resumeDeferredStaleClose({ source: 'timer' }, h.ctx);
  assert.equal(h.runs.length, runsWhenDone);
});

test('a deferred cancel is dropped when that close is no longer the pending one', async (t) => {
  const start = 1_700_000_000_000;
  t.mock.timers.enable({ apis: ['Date'], now: start });
  const h = harness({ response: 'cancel', run: (command) => {
    if (command === 'close') throw NOT_BACKABLE();
    if (command === 'cancel-close') throw TOO_EARLY(start / 1000 + 3600);
  } });
  await close.onCloseIntentObserved(EVENT, h.ctx);
  // Replaced by a newer backed state meanwhile (the honest answer inside the cancel delay).
  h.ctx.pending = { active: true, epoch: 7, stateVersion: 13, closeIntentDigest: `0x${'33'.repeat(32)}` };
  t.mock.timers.setTime(start + 3600_000);
  await close.resumeDeferredStaleClose({ source: 'timer' }, h.ctx);
  assert.deepEqual(cancels(h), ['cancel-close']);
  assert.equal(h.state.staleCloseDeferred, null);
  assert.ok(h.logs.includes('STALE_CLOSE_DEFERRAL_DROPPED'));
});

test('a close that already had its one cancel is never cancelled again: one replacement attempt instead', async () => {
  const h = harness({ response: 'cancel', run: (command) => { if (command === 'cancel-close') throw SPENT(); } });
  await close.onCloseIntentObserved(EVENT, h.ctx);
  assert.deepEqual(h.runs, ['cancel-close', 'close'], 'no second cancel; the newer head replaces the stale close');
  assert.ok(h.alerts.includes('STALE_CLOSE_CANCEL_SPENT'));
  assert.equal(h.state.staleCloseDeferred, undefined);
  assert.deepEqual(h.signals, ['close_submitted'], 'a replacement is not a cancel');
  assert.deepEqual([...h.actions.values()], ['ok']);
});

// hunt-2 J2-01: this used to reject, which stopped the chain watcher at that block and re-ran the
// failing CLI on every poll. The handler now returns; the timer owns the retry.
test('any other failure of the defense is retried by the timer, not by wedging the chain watcher', async (t) => {
  const start = 1_700_000_000_000;
  t.mock.timers.enable({ apis: ['Date'], now: start });
  const h = harness({ response: 'cancel', run: () => { throw Object.assign(new Error('nonce too low'), { stderr: 'error: nonce too low' }); } });
  const outcome = await close.onCloseIntentObserved(EVENT, h.ctx);
  assert.equal(outcome, undefined, 'the handler returns: the watcher cursor advances');
  assert.deepEqual(h.runs, ['cancel-close', 'close'], 'both responses were tried once');
  assert.equal(h.state.staleCloseDeferred.failedRounds, 1);
  assert.equal(h.state.staleCloseDeferred.retryAt, start / 1000 + 60);
  assert.equal(h.actions.size, 0, 'the action is released for the timer');
  assert.ok(h.alerts.includes('STALE_CLOSE_RESPONSE_FAILED'));
});
