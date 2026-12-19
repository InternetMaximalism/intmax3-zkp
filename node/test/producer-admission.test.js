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
