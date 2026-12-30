'use strict';
// Immunefi #104962 (fix agent K2): the JS side of the posted-head close.
//   * api/lib/posted-head-close.js reads the two posted-head outcomes of `channel_member close`;
//   * the cluster watchdog treats "the posted head's block is not finalized yet" as a wait: the
//     halted channel stays halted-and-open, the close is retried on the next tick and adopted
//     when it succeeds.
const test = require('node:test');
const assert = require('node:assert/strict');
const {
  AWAITING_FINALIZATION, postedHeadAwaitingFinalization, postedHeadCloseSubmitted,
} = require('../../api/lib/posted-head-close');
const { createCluster } = require('../../api/lib/cluster');

const HEAD = `0x${'ab'.repeat(32)}`;
// The exact shapes `src/bin/channel_member.rs` prints (resolve_posted_head_close / cmd_close).
const awaitingStderr = `error: [close] ${AWAITING_FINALIZATION}: the channel's newest signed sub-block (rollup block 41) carries head ${HEAD}, for which this member holds a verified exit kit but not every co-signer's signature. The block is not finalized yet (latest finalized rollup block 39), so neither this head nor its predecessor is closable right now.`;
const submittedStdout = `[close] wrote close_intent.json\n[close] close intent submitted on-chain in POSTED-HEAD mode (rollup block 41, head ${HEAD}).\n[close] close intent submitted on-chain. Wait the challenge period, then run \`settle\`.\n`;

test('a close that stopped at an unfinalized posted head is recognized as a wait', () => {
  const failure = Object.assign(new Error('Command failed: channel_member close'), { stderr: Buffer.from(awaitingStderr) });
  assert.deepEqual(postedHeadAwaitingFinalization(failure), {
    code: AWAITING_FINALIZATION, postedBlock: 41, latestFinalizedBlock: 39,
  });
  // The marker alone (no parsable numbers) is still a wait, never an ordinary failure.
  assert.deepEqual(postedHeadAwaitingFinalization(new Error(`x ${AWAITING_FINALIZATION} y`)), {
    code: AWAITING_FINALIZATION, postedBlock: null, latestFinalizedBlock: null,
  });
  // Every other failure is not a posted-head wait.
  assert.equal(postedHeadAwaitingFinalization(new Error('manager unavailable')), null);
  assert.equal(postedHeadAwaitingFinalization(Object.assign(new Error('x'), { stderr: 'close-timing-refusal: {"code":"ChannelThawing"}' })), null);
  assert.equal(postedHeadAwaitingFinalization(null), null);
});

test('a submitted posted-head close is told apart from an ordinary close', () => {
  assert.deepEqual(postedHeadCloseSubmitted(submittedStdout), { postedBlock: 41, headDigest: HEAD });
  assert.equal(postedHeadCloseSubmitted('[close] close intent submitted on-chain. Wait the challenge period, then run `settle`.\n'), null);
  assert.equal(postedHeadCloseSubmitted(''), null);
});

function manualClock() {
  let now = 1_000_000;
  return { now: () => now, advance: (ms) => { now += ms; }, setTimeout: () => 0, clearTimeout: () => {} };
}

test('the auto-close watchdog waits for finalization and closes on a later tick', async () => {
  const clock = manualClock();
  const store = {};
  const logs = [];
  let finalized = false;
  let attempts = 0;
  const cluster = createCluster({
    self: { url: 'http://h0', slots: [0] },
    peers: [{ url: 'http://h1', slots: [1] }],
    memberCount: () => 2,
    signPartial: async () => { throw new Error('unused'); },
    merge: async () => { throw new Error('unused'); },
    post: async () => ({ ok: true }),
    clock,
    warnMs: 10, haltMs: 20, closeMs: 100, watchdogMs: 1_000,
    persistHalt: (ch, info) => { if (info) store[ch] = info; else delete store[ch]; },
    loadHalt: (ch) => store[ch] || null,
    onAutoClose: async () => {
      attempts += 1;
      if (!finalized) throw Object.assign(new Error('Command failed'), { stderr: awaitingStderr });
      return { postedHead: postedHeadCloseSubmitted(submittedStdout) };
    },
    log: { info() {}, warn() {}, error: (line) => logs.push(line) },
  });

  await cluster.onHalt({ channel: 7, nextDigest: '0xd1', since: clock.now(), missing: [1] });
  cluster.watch(7);
  clock.advance(101);

  // Tick 1: the posted head's block is not finalized. Not closed, reported as a wait.
  await cluster.tick();
  assert.equal(attempts, 1);
  assert.equal(cluster.halted(7).closedAt, undefined, 'a wait must not mark the channel closed');
  assert.match(logs.at(-1), /auto-close waits for rollup block 41 to finalize \(latest finalized 39\)/);
  assert.doesNotMatch(logs.at(-1), /auto-close failed/);

  // Tick 2: finalized. The same call now closes in posted-head mode.
  finalized = true;
  await cluster.tick();
  assert.equal(attempts, 2);
  const halt = cluster.halted(7);
  assert.ok(halt.closedAt, 'the close is adopted once it succeeds');
  assert.deepEqual(halt.close, { postedHead: { postedBlock: 41, headDigest: HEAD } });

  // Tick 3: nothing left to do.
  await cluster.tick();
  assert.equal(attempts, 2);
});
