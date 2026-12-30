'use strict';
// hunt-2 T1-2 (delegate side), S1 claim 2 / remedies 4a-4b, E4-4. The delegate stack had no cancel
// sender. It now cancels a FOREIGN close on an older head when its own newest co-signed head is
// not backable on L1, leaves a backable head to the publisher (replace), and never mistakes a
// transient readiness failure for "not backable".
// Stubs: the CLI (`cli.run` plays `channel_member cancel-close`), the publisher's readiness
// check, and L1 (`readDurableCloseState`).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const exit = require('../delegate/branches/exit');
const cancelClose = require('../delegate/cancel-close');
const { SnapshotVault } = require('../delegate/snapshot-vault');

const MANAGER = '0x4444444444444444444444444444444444444444';
const HEAD = `0x${'a9'.repeat(32)}`; // our newest co-signed head, v9
const PREV = `0x${'a8'.repeat(32)}`; // its predecessor, v8
const FOREIGN_CLOSE = `0x${'f7'.repeat(32)}`; // close id of somebody else's close on v7
const NOT_BACKABLE = () => new Error('public-close readiness check failed: close roots/anchor are not finalized: backingRootFinalized=false, signedFundRootFinalized=true, anchor=41, latestFinalized=40');
const TRANSIENT = () => new Error('public-close readiness check failed: durable head advanced during the pinned manager read; retry from the new head');
const cliError = (stderr) => Object.assign(new Error('Command failed: channel_member'), { stderr });

function fixture({ readiness = () => { throw NOT_BACKABLE(); }, run = () => {}, withSender = true, pending, pinned } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'delegate-cancel-'));
  const vault = new SnapshotVault(dir, 7);
  const snapshot = (digest, prevDigest, stateVersion) => ({
    record: { memberCount: 3, delegateCount: 1 },
    state: { digest, prevDigest, epoch: 4, balanceState: { stateVersion } },
    members: [],
  });
  vault.save(snapshot(HEAD, PREV, 9));
  vault.save(snapshot(PREV, `0x${'a7'.repeat(32)}`, 8));
  const state = {
    actions: {}, mode: 'exiting',
    acceptedHead: { digest: HEAD, epoch: 4, stateVersion: 9 },
    closeLifecycle: { schemaVersion: 1, phase: exit.CLOSE_PHASES.SUBMITTED, closeIntentDigest: FOREIGN_CLOSE,
      challengeDeadline: '1700090000', closeRequestGeneration: '1' },
    ...(pinned ? { publicClosePublication: pinned } : {}),
  };
  const store = {
    state,
    get(key) { return state[key]; },
    set(key, value) { state[key] = value; return value; },
    claimAction() { return true; }, hasAction() { return false; }, completeAction() {}, releaseAction() {},
    findTicket() { return null; }, upsertTicket() {}, listTickets() { return []; },
  };
  const runs = [], alerts = [], logs = [], readinessCalls = [], advanced = [];
  const chainPending = pending || { active: true, closeIntentDigest: FOREIGN_CLOSE, epoch: 4, stateVersion: 7,
    epochExact: '4', stateVersionExact: '7', challengeDeadlineExact: '1700090000', closeFreezeNonceExact: '1' };
  const ctx = {
    ch: { id: 7, manager: MANAGER }, slot: 3, recipient: null, store,
    sm: { signal() {} },
    log: { debug(v) { logs.push(v); }, info(v) { logs.push(v); }, warn(v) { logs.push(v); }, error(v) { logs.push(v); } },
    alert: { async raise(...args) { alerts.push(args[2]); } },
    snapshotVault: vault,
    backingVault: { loadVerified: () => null },
    publicClosePublisher: {
      async checkReadiness({ acceptedHead }) { readinessCalls.push(acceptedHead.digest); return readiness(acceptedHead); },
      async advance({ acceptedHead }) { advanced.push(acceptedHead.digest); return { phase: 'awaitingChallengeDeadline' }; },
    },
    cancelSender: withSender ? cancelClose.makeDelegateCancelSender({
      cli: { async run(channelId, cwd, args, env) { runs.push({ channelId, cwd, args, env }); return run(runs.length); } },
      workDir: path.join(dir, 'cancel-work'), rpc: 'http://rpc.invalid', verifier: '0xverifier', account: 'delegate-cancel',
      reservedAccounts: ['release-close-account'],
    }) : null,
    readDurableCloseState: async () => ({
      status: 1, closeRequestGenerationExact: '1', pending: ctx.chainPending,
      durable: { number: 60, hash: `0x${'60'.repeat(32)}`, timestamp: 1_700_000_000 },
    }),
    chainPending,
  };
  return { ctx, store, state, runs, alerts, logs, readinessCalls, advanced, dir, vault };
}
const TICK = { source: 'timer', kind: 'recovery' };

test('a foreign close on an older head, our newest head not backable: the delegate cancels it', async () => {
  const f = fixture();
  await exit.onRecoveryTick(TICK, f.ctx);
  assert.equal(f.runs.length, 1, 'one cancel');
  const call = f.runs[0];
  assert.equal(call.channelId, 7);
  assert.deepEqual(call.args, ['cancel-close', MANAGER, 'http://rpc.invalid'], 'the same CLI command the co-signer uses');
  assert.equal(call.env.CANCEL_SV, '0xverifier');
  assert.equal(call.env.INTMAX_L1_ACCOUNT, 'delegate-cancel');
  assert.equal(call.env.CANCEL_SIGNED_HEAD, f.vault.fileFor(HEAD), 'the revived head is OUR newest archived signed snapshot');
  assert.equal(JSON.parse(fs.readFileSync(call.env.CANCEL_SIGNED_HEAD, 'utf8')).state.digest, HEAD);
  assert.deepEqual(f.readinessCalls, [HEAD]);
  assert.deepEqual(f.advanced, [], 'no publication in the tick that cancelled');
  assert.equal(f.state.staleCloseCancel.status, 'sent');
  assert.ok(f.alerts.includes('STALE_CLOSE_CANCELLED'));

  // Until the chain shows the cancel, later ticks do not send a second one.
  await exit.onRecoveryTick(TICK, f.ctx);
  assert.equal(f.runs.length, 1);
});

test('our newest head IS backable: no cancel; the publisher replaces the stale close', async () => {
  const f = fixture({ readiness: (head) => ({ ready: true, signedHeadDigest: head.digest }) });
  await exit.onRecoveryTick(TICK, f.ctx);
  assert.deepEqual(f.runs, [], 'a backable head spends no cancel');
  assert.deepEqual(f.advanced, [HEAD], 'the publisher advances our newest head (the replacement)');
});

test('a transient readiness failure is neither "not backable" nor a reason to cancel', async (t) => {
  const start = 1_700_000_000_000;
  t.mock.timers.enable({ apis: ['Date'], now: start });
  let transient = true;
  const f = fixture({ readiness: () => { throw transient ? TRANSIENT() : NOT_BACKABLE(); } });
  await exit.onRecoveryTick(TICK, f.ctx);
  assert.deepEqual(f.runs, []);
  assert.equal(f.state.staleCloseCancel.status, 'undetermined');
  // The native readiness probe is rate limited, not run on every tick.
  await exit.onRecoveryTick(TICK, f.ctx);
  assert.equal(f.readinessCalls.length, 1);
  transient = false;
  t.mock.timers.setTime(start + 60_000);
  await exit.onRecoveryTick(TICK, f.ctx);
  assert.equal(f.runs.length, 1, 'once the check answers "not backable", the cancel is sent');
});

test('not a foreign stale close: nothing is cancelled', async () => {
  // (a) The pending close is at our head's version.
  const same = fixture({ pending: { active: true, closeIntentDigest: FOREIGN_CLOSE, epoch: 4, stateVersion: 9, epochExact: '4', stateVersionExact: '9', challengeDeadlineExact: '1700090000', closeFreezeNonceExact: '1' } });
  await exit.onRecoveryTick(TICK, same.ctx);
  assert.deepEqual(same.runs, []);
  assert.deepEqual(same.readinessCalls, [], 'not even probed');
  // (b) The pending close is the predecessor OUR publisher is pinned to (our own fallback close).
  const own = fixture({
    pending: { active: true, closeIntentDigest: FOREIGN_CLOSE, epoch: 4, stateVersion: 8, epochExact: '4', stateVersionExact: '8', challengeDeadlineExact: '1700090000', closeFreezeNonceExact: '1' },
    pinned: { schemaVersion: 1, acceptedHeadDigest: PREV, fallbackFromHeadDigest: HEAD, progress: { phase: 'ready' } },
  });
  await exit.onRecoveryTick(TICK, own.ctx);
  assert.deepEqual(own.runs, [], 'a delegate does not cancel its own close');
});

test('CancelTooEarly waits for the named L1 time; a spent cancel is never retried', async (t) => {
  const start = 1_700_000_000_000;
  t.mock.timers.enable({ apis: ['Date'], now: start });
  const notBefore = start / 1000 + 1800;
  let phase = 'early';
  const f = fixture({ run: () => {
    if (phase === 'early') throw cliError(`close-timing-refusal: ${JSON.stringify({ code: 'CancelTooEarly', retryAt: notBefore, observedAt: notBefore - 1800, waitSecs: 1800 })}\n`);
    if (phase === 'spent') throw cliError('close-timing-refusal: {"code":"CloseAlreadyCancelledOnce","retryAt":null,"observedAt":null,"waitSecs":null}\n');
  } });
  await exit.onRecoveryTick(TICK, f.ctx);
  assert.equal(f.state.staleCloseCancel.status, 'deferred');
  assert.equal(f.state.staleCloseCancel.retryAt, notBefore);
  for (let i = 0; i < 5; i += 1) await exit.onRecoveryTick(TICK, f.ctx);
  assert.equal(f.runs.length, 1, 'no run before the time');
  assert.ok(f.advanced.length > 0, 'the tick still serves the publisher while waiting');
  phase = 'spent';
  t.mock.timers.setTime(start + 1800_000);
  await exit.onRecoveryTick(TICK, f.ctx);
  assert.equal(f.runs.length, 2);
  assert.equal(f.state.staleCloseCancel.status, 'spent');
  t.mock.timers.setTime(start + 86_400_000);
  for (let i = 0; i < 5; i += 1) await exit.onRecoveryTick(TICK, f.ctx);
  assert.equal(f.runs.length, 2, 'CloseAlreadyCancelledOnce is final for that close');
  assert.ok(f.alerts.includes('STALE_CLOSE_CANCEL_SPENT'));
});

test('a dying cancel CLI never throws into the recovery tick and backs off 60 s .. 15 min', async (t) => {
  const start = 1_700_000_000_000;
  t.mock.timers.enable({ apis: ['Date'], now: start });
  const f = fixture({ run: () => { throw cliError('error: forge cancelClose step failed'); } });
  const delays = [];
  let now = start;
  for (let attempt = 1; attempt <= 6; attempt += 1) {
    await exit.onRecoveryTick(TICK, f.ctx); // resolves
    assert.equal(f.runs.length, attempt);
    assert.equal(f.state.staleCloseCancel.attempts, attempt);
    delays.push(f.state.staleCloseCancel.retryAt - now / 1000);
    await exit.onRecoveryTick(TICK, f.ctx);
    assert.equal(f.runs.length, attempt, 'no run before the retry time');
    now = f.state.staleCloseCancel.retryAt * 1000;
    t.mock.timers.setTime(now);
  }
  assert.deepEqual(delays, [60, 120, 240, 480, 900, 900]);
  assert.ok(f.alerts.includes('STALE_CLOSE_CANCEL_FAILED'));
});

test('without a cancel sender the exposure is raised once, and nothing else changes', async () => {
  const f = fixture({ withSender: false });
  await exit.onRecoveryTick(TICK, f.ctx);
  await exit.onRecoveryTick(TICK, f.ctx);
  assert.equal(f.alerts.filter((code) => code === 'STALE_CLOSE_NO_CANCEL_SENDER').length, 1);
  assert.equal(f.advanced.length, 2, 'the publisher path runs as before');
});

test('the sender refuses the publisher account and a relative snapshot path', async () => {
  const cli = { async run() {} };
  assert.throws(() => cancelClose.makeDelegateCancelSender({ cli, workDir: '/tmp/x', rpc: 'http://r', account: 'release-close-account', reservedAccounts: ['release-close-account'] }), /separate nonce lanes/);
  assert.throws(() => cancelClose.makeDelegateCancelSender({ cli, workDir: '/tmp/x', rpc: 'http://r', account: 'bad account' }), /keystore selector/);
  const sender = cancelClose.makeDelegateCancelSender({ cli, workDir: fs.mkdtempSync(path.join(os.tmpdir(), 'cs-')), rpc: 'http://r' });
  await assert.rejects(sender.cancel({ channelId: 7, manager: MANAGER, snapshotFile: 'relative.json' }), /absolute/);
});

test('S1 4b: the close-head selector falls back only when the newest head is not backable', async () => {
  assert.equal(cancelClose.isHeadNotBackableYet(NOT_BACKABLE()), true);
  assert.equal(cancelClose.isHeadNotBackableYet(TRANSIENT()), false);
  assert.equal(cancelClose.isHeadNotBackableYet(new Error('ChannelThawing(1700003600)')), false);
  const f = fixture({ readiness: () => { throw TRANSIENT(); } });
  const proof = { slot: 3, pkG: '0x01', participantRoot: '0x02', activeParticipantCount: 4, siblings: [] };
  await assert.rejects(
    exit.selectReadyCloseHead(f.ctx, f.state.acceptedHead, proof),
    /durable head advanced/,
    'a transient failure is surfaced for a retry, never answered by freezing on an older head',
  );
  assert.deepEqual(f.readinessCalls, [HEAD], 'no predecessor was even examined');
});
