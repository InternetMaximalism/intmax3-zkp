'use strict';
// Block-producer admission against the channel's CURRENT L1 close state (hunt-2 T1-1 / E6-4).
// One journaled sub-block of a channel that has EXITED stops every later block of every channel
// (L1 refuses it for good, block numbers are sequential, the journal is append-only), so the
// producer must not admit it. A FROZEN channel is admitted: its sub-block posts.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('fs'), os = require('os'), path = require('path');

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'producer-admission-'));
process.env.INTMAX_WORK_DIR = work;
process.env.INTMAX_CHANNELS = '7,8,9';

const cli = require('../../api/lib/cli');
const admission = require('../../api/lib/producer-admission');
const producer = require('../../api/lib/block-producer');

const MATERIALIZER = '0x' + '56'.repeat(20), MANAGER = '0x' + '9a'.repeat(20), ROLLUP = '0x' + '34'.repeat(20);
const ZERO_ADDRESS = '0x' + '0'.repeat(40), ZERO_WORD = '0x' + '0'.repeat(64);
const NOW = 1_800_000_000;
const word = value => BigInt(value).toString(16).padStart(64, '0');
// getPendingClose(): tuple offset, then active, closeNonce, finalEpoch, finalSmallBlockNumber,
// closeFreezeNonce, challengeDeadline, and the rest of the struct.
const pendingCloseData = (active, deadline) => '0x' + [32, active ? 1 : 0, 3, 4, 5, 6, deadline, 0xabc, 0xdef].map(word).join('');

// The tests of the hunt-2 rules run as the local devnet, where the queue rule (H4-06) is off.
let chain = 31337;
cli.chainId = () => chain;
let l1, reads;
function reset(channels) {
  l1 = channels; reads = [];
  for (const ch of [7, 8, 9]) {
    fs.rmSync(cli.wc(ch, ''), { recursive: true, force: true });
    fs.mkdirSync(cli.wc(ch, ''), { recursive: true });
    if (ch !== 8) fs.writeFileSync(cli.wc(ch, 'settlement.json'), JSON.stringify({ manager: MANAGER, rollup: ROLLUP, close_funding_materializer: MATERIALIZER }));
  }
}
cli.sh = (bin, args) => {
  assert.equal(bin, 'cast');
  assert.equal(args[0], 'call');
  const [address, sig, arg] = args.slice(1, 4);
  reads.push(sig.split('(')[0]);
  if (l1.rpcDown) throw Object.assign(new Error('cast call failed'), { stderr: 'error sending request: connection refused' });
  if (sig.startsWith('getPendingClose')) {
    assert.equal(address, MANAGER, 'the pending close is read from the channel\'s bound Manager');
    const answers = Object.values(l1).find(c => c && c.pending) || {};
    return pendingCloseData(answers.pending.active, answers.pending.deadline) + '\n';
  }
  assert.equal(address, MATERIALIZER);
  const answers = l1[Number(arg)] || {};
  if (sig.startsWith('recordPost')) {
    assert.deepEqual(args.slice(5, 7), ['--from', ROLLUP], 'the probe is sent as the rollup');
    if (answers.postRefused) throw Object.assign(new Error('cast call failed'), { stderr: 'execution reverted, data: "0x13d6fe1a"' });
    if (answers.probeDown) throw Object.assign(new Error('cast call failed'), { stderr: 'error sending request: timed out' });
    return '0x\n';
  }
  if (sig.startsWith('managerOfChannel')) return (answers.manager || ZERO_ADDRESS) + '\n';
  if (sig.startsWith('materializedChannelExit')) return (answers.exited || ZERO_WORD) + '\n';
  if (sig.startsWith('frozenGeneration')) return String(answers.frozen || 0) + '\n';
  throw new Error('unexpected view ' + sig);
};

test('a channel with no settlement stack, or no bound Manager, is admitted without further reads', () => {
  reset({});
  assert.equal(admission.assertAdmissible(8, 'stage'), null, 'no settlement.json');
  assert.deepEqual(reads, []);
  assert.equal(admission.assertAdmissible(7, 'post'), null, 'unbound on L1');
  assert.deepEqual(reads, ['managerOfChannel']);
});

test('an active bound channel is admitted in both phases', () => {
  reset({ 7: { manager: MANAGER } });
  for (const phase of ['stage', 'post']) {
    const state = admission.assertAdmissible(7, phase);
    assert.equal(state.exited, false);
    assert.equal(state.frozen, false);
  }
});

test('an EXITED channel is refused when staging and when posting the signed block', () => {
  reset({ 7: { manager: MANAGER, frozen: 4, exited: '0x' + 'ab'.repeat(32) } });
  for (const phase of ['stage', 'post']) {
    assert.throws(() => admission.assertAdmissible(7, phase), (error) => {
      assert.equal(error.code, 'PRODUCER_ADMISSION_CHANNEL_EXITED');
      assert.equal(error.status, 409);
      assert.match(error.message, /ChannelAlreadyExited/);
      return true;
    });
  }
});

test('a FROZEN channel: no NEW block is staged (nothing is signed yet); its already signed block IS journaled', () => {
  reset({ 7: { manager: MANAGER, frozen: 3 } });
  assert.throws(() => admission.assertAdmissible(7, 'stage'), (error) => {
    assert.equal(error.code, 'PRODUCER_ADMISSION_CHANNEL_FROZEN');
    assert.equal(error.status, 409);
    assert.match(error.message, /Nothing was signed/);
    assert.equal(error.channelId, 7);
    return true;
  });
  // The N-of-N signed block is final for its members and its payee, and posting it inside the
  // post window is what makes a stale pending close unfinalizable: a freeze never refuses it.
  const state = admission.assertAdmissible(7, 'post');
  assert.deepEqual(state, { exited: false, frozen: true, frozenGeneration: '3' });
  // The freeze of a sibling does not concern this channel.
  reset({ 7: { manager: MANAGER, frozen: 3 }, 9: { manager: MANAGER } });
  assert.equal(admission.assertAdmissible(9, 'stage').frozen, false);
});

test('an unreadable L1: staging fails closed, the signed post fails open', () => {
  reset({ rpcDown: true });
  assert.throws(() => admission.assertAdmissible(7, 'stage'), { code: 'PRODUCER_ADMISSION_L1_UNREADABLE' });
  const quiet = console.error; console.error = () => {};
  try { assert.equal(admission.assertAdmissible(7, 'post'), null); }
  finally { console.error = quiet; }
  assert.throws(() => admission.assertAdmissible(7, 'sign'), /phase must be stage or post/);
});

// The producer client's gate in front of `postInterChannel`.
test('postInterChannel gate: a NEW block of an exited channel is refused; a replay of a committed one is not', async () => {
  reset({ 7: { manager: MANAGER, frozen: 4, exited: '0x' + 'ab'.repeat(32) }, 9: { manager: MANAGER, frozen: 1 } });
  const head = { channelId: 7, stateDigest: '0x' + '11'.repeat(32), stateVersion: 5 };
  const producerStatus = async () => ({ channelHeads: [head, { channelId: 9, stateDigest: '0x' + '22'.repeat(32), stateVersion: 2 }] });
  // A successor the producer has not journaled: refused before the daemon is asked anything.
  await assert.rejects(
    producer.refuseBlockOfExitedChannel({ channelId: 7, digest: '0x' + '33'.repeat(32), balanceState: { stateVersion: 6 } }, { producerStatus }),
    { code: 'PRODUCER_ADMISSION_CHANNEL_EXITED' });
  // The head the producer already holds (crash recovery replays the same request for its receipt).
  await producer.refuseBlockOfExitedChannel({ channelId: 7, digest: head.stateDigest.toUpperCase().replace('0X', '0x'), balanceState: { stateVersion: 5 } }, { producerStatus });
  // An older committed block of the channel.
  await producer.refuseBlockOfExitedChannel({ channelId: 7, digest: '0x' + '44'.repeat(32), balanceState: { stateVersion: 4 } }, { producerStatus });
  // A frozen channel's new block is admitted, and so is a channel with no settlement stack.
  await producer.refuseBlockOfExitedChannel({ channelId: 9, digest: '0x' + '55'.repeat(32), balanceState: { stateVersion: 3 } }, { producerStatus });
  await producer.refuseBlockOfExitedChannel({ channelId: 8, digest: '0x' + '66'.repeat(32), balanceState: { stateVersion: 1 } }, { producerStatus });
});

// ── hunt-3 H4-06: a block is journaled only behind a queue that drains inside the post window ──
function queueL1({ frozen = 0, finalized = 100, challengePeriod = 86400, deadline = 0, down = false }) {
  const calls = [];
  const original = cli.sh;
  cli.sh = (bin, args) => {
    const [address, sig, ...rest] = args.slice(1);
    calls.push([sig.split('(')[0], ...rest.filter(a => !String(a).startsWith('--') && !/^http/.test(a))]);
    if (down) throw Object.assign(new Error('cast call failed'), { stderr: 'connection refused' });
    if (sig.startsWith('managerOfChannel')) return MANAGER + '\n';
    if (sig.startsWith('frozenGeneration')) return frozen + '\n';
    if (sig.startsWith('materializedChannelExit')) return ZERO_WORD + '\n';
    if (sig.startsWith('latestFinalizedBlockNumber')) { assert.equal(address, ROLLUP); return finalized + '\n'; }
    if (sig.startsWith('GRACE_BEFORE_PROCESS_SECS')) { assert.equal(address, MANAGER); return '600\n'; }
    if (sig.startsWith('challengePeriod')) return challengePeriod + '\n';
    if (sig.startsWith('postAdmissibleAt')) { assert.equal(address, MATERIALIZER); return (frozen === 0 || Number(rest[1]) <= deadline) + '\n'; }
    throw new Error('unexpected view ' + sig);
  };
  return { calls, restore: () => { cli.sh = original; } };
}
function publicChannel() {
  reset({});
  chain = 11155111;
  fs.writeFileSync(cli.wc(7, 'channel_backing.json'), JSON.stringify({ rollup: ROLLUP }));
}
const headAt = (blockNumber) => async () => ({ blockNumber });

test('H4-06 stage: refused while the queue in front of the new block would not drain inside grace + challenge period', async (t) => {
  publicChannel(); t.after(() => { chain = 31337; });
  // window = 600 + 86400 = 87000 s; W = (backlog + 1) * 1200 + 600.
  let l;
  l = queueL1({ finalized: 100 });
  assert.deepEqual(await admission.assertQueueDrains(7, 'stage', headAt(170)), { backlog: 71, drainSecs: 85800 });
  await assert.rejects(admission.assertQueueDrains(7, 'stage', headAt(171)), (error) => {
    assert.deepEqual([error.code, error.status, error.backlog, error.drainSecs, error.window], ['PRODUCER_ADMISSION_BACKLOG', 409, 72, 87000, 87000]);
    assert.match(error.message, /Nothing was signed/);
    return true;
  });
  l.restore();
  // A short challenge period shortens the window.
  l = queueL1({ finalized: 100, challengePeriod: 3600 });
  await assert.rejects(admission.assertQueueDrains(7, 'stage', headAt(103)), { code: 'PRODUCER_ADMISSION_BACKLOG' });
  assert.ok(await admission.assertQueueDrains(7, 'stage', headAt(101)));
  l.restore();
  // Unreadable: nothing is staged.
  l = queueL1({ down: true });
  await assert.rejects(admission.assertQueueDrains(7, 'stage', headAt(100)), { code: 'PRODUCER_ADMISSION_L1_UNREADABLE' });
  l.restore();
});

test('H4-06 post: a signed block of a frozen channel is not journaled when L1 says the window ends first', async (t) => {
  publicChannel(); t.after(() => { chain = 31337; });
  const now = () => 1_000_000;
  // Not frozen: L1 answers true for every time.
  let l = queueL1({ frozen: 0, finalized: 100 });
  assert.ok(await admission.assertQueueDrains(7, 'post', headAt(160), now));
  l.restore();
  // Frozen, deadline after now + W (W = 3 * 1200 + 600 = 4200): journaled.
  l = queueL1({ frozen: 2, finalized: 100, deadline: 1_004_200 });
  assert.deepEqual(await admission.assertQueueDrains(7, 'post', headAt(102), now), { backlog: 3, drainSecs: 4200 });
  assert.deepEqual(l.calls.find(c => c[0] === 'postAdmissibleAt'), ['postAdmissibleAt', '7', '1004200']);
  l.restore();
  // One more block in front: the deadline is missed.
  l = queueL1({ frozen: 2, finalized: 100, deadline: 1_004_200 });
  await assert.rejects(admission.assertQueueDrains(7, 'post', headAt(103), now), (error) => {
    assert.deepEqual([error.code, error.status], ['PRODUCER_ADMISSION_POST_WINDOW', 409]);
    assert.match(error.message, /The signed head is kept; retry/);
    return true;
  });
  l.restore();
  // L1 unreadable right after the channel was seen frozen: a retry, not a journal write.
  l = queueL1({ down: true });
  await assert.rejects(admission.assertQueueDrains(7, 'post', headAt(103), now), { code: 'PRODUCER_ADMISSION_L1_UNREADABLE' });
  l.restore();
  // ...but for a channel last seen NOT frozen the signed block is journaled (fund safety).
  l = queueL1({ frozen: 0, finalized: 100 });
  await admission.assertQueueDrains(7, 'post', headAt(101), now);
  l.restore();
  l = queueL1({ down: true });
  const quiet = console.error; console.error = () => {};
  try { assert.equal(await admission.assertQueueDrains(7, 'post', headAt(101), now), null); } finally { console.error = quiet; }
  l.restore();
});

test('H4-06: the producer client asks before journaling, and still answers a replay of a block it holds', async (t) => {
  publicChannel(); t.after(() => { chain = 31337; });
  const head = { channelId: 7, stateDigest: '0x' + '11'.repeat(32), stateVersion: 5 };
  const producerStatus = async () => ({ blockNumber: 400, channelHeads: [head] });
  const l = queueL1({ frozen: 2, finalized: 100, deadline: 5 });
  t.after(l.restore);
  // closeState (hunt-2 rule) uses the same views.
  await assert.rejects(producer.refuseBlockOfExitedChannel({ channelId: 7, digest: '0x' + '33'.repeat(32), balanceState: { stateVersion: 6 } }, { producerStatus }),
    { code: 'PRODUCER_ADMISSION_POST_WINDOW' });
  await producer.refuseBlockOfExitedChannel({ channelId: 7, digest: head.stateDigest, balanceState: { stateVersion: 5 } }, { producerStatus });
});

test('H4-06: the devnet and a channel without a settlement stack are not gated', async () => {
  reset({});
  const l = queueL1({ down: true });
  try {
    assert.equal(await admission.assertQueueDrains(7, 'stage', headAt(9999)), null, 'devnet');
    chain = 11155111;
    assert.equal(await admission.assertQueueDrains(8, 'stage', headAt(9999)), null, 'no settlement.json');
  } finally { chain = 31337; l.restore(); }
});
