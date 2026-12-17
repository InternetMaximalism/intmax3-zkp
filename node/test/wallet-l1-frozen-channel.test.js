'use strict';
// M7 liveness gap (2): a validity candidate that still carries a sub-block of a channel the
// Manager has frozen or materialized can never post (contracts/test/FrozenChannelBatchPost.t.sol),
// and the producer journal cannot drop that block (tests/block_producer_service.rs). The L1
// publish step must refuse with an operator-readable error BEFORE any transaction, not revert on
// L1 and retry forever.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../../api/lib/wallet-l1.js'), 'utf8');

const ROLLUP = '0x' + '34'.repeat(20), MATERIALIZER = '0x' + '56'.repeat(20), MANAGER_A = '0x' + '78'.repeat(20);
const ZERO_ADDRESS = '0x' + '0'.repeat(40), ZERO_WORD = '0x' + '0'.repeat(64);
// Values cross the vm realm boundary; compare their JSON shape, not their prototypes.
const plain = value => JSON.parse(JSON.stringify(value));

// `timers`: when given, the module's setTimeout is captured there as { ms, fn } instead of armed,
// so a test drives the withheld-candidate watch by hand. `publishError` makes the L1 publish fail.
function runner({ l1 = {}, settlement = true, subBlocks = [{ channelId: 7 }, { channelId: 9 }], timers = null, thawUntil = 0, publishError = null } = {}) {
  const id = '0x' + '12'.repeat(32);
  const posting = { receipt: { candidateId: id, initialBlockNumber: 4, finalBlockNumber: 4 + subBlocks.length }, subBlocks };
  const casts = []; let published = false; let publishes = 0; const written = {};
  const cli = { REPO: '/repo', WORK: '/work', RPC: 'http://localhost:8558', chainId: () => 31337, CHANNELS: [7, 9],
    rollupOf: () => ROLLUP, wc: (ch, name) => `/work/ch${ch}/` + name, DEVNET_CHAIN_ID: 31337,
    readJson(file) {
      if (file.endsWith('settlement.json')) return { rollup: ROLLUP, manager: MANAGER_A, close_funding_materializer: MATERIALIZER };
      if (file.endsWith('wallet-l1.json')) return { validityConfig: '/pinned-config.json' };
      if (file.endsWith('wallet_validity_receipt.json')) return { candidateId: id, transactionHash: 'tx' };
      throw new Error('unexpected read ' + file);
    },
    writeJson(file, value) { written[file] = JSON.parse(JSON.stringify(value)); },
    sh(bin, args) {
      if (bin === 'cast' && args[0] === 'call') {
        if (args[2].startsWith('closeThawUntil')) {
          assert.equal(args[1], MANAGER_A, 'the thaw deadline is read from the channel\'s bound manager');
          return String(thawUntil) + '\n';
        }
        casts.push(args.slice(1, 4));
        const [address, sig, arg] = args.slice(1, 4);
        assert.equal(address, MATERIALIZER, 'only the materializer is read');
        const answers = l1[Number(arg)] || {};
        if (sig.startsWith('managerOfChannel')) return (answers.manager || ZERO_ADDRESS) + '\n';
        if (sig.startsWith('materializedChannelExit')) return (answers.exited || ZERO_WORD) + '\n';
        if (sig.startsWith('frozenGeneration')) return String(answers.frozen || 0) + '\n';
      }
      return '';
    },
    async cliAsync() {
      publishes += 1;
      if (publishError) throw new Error(publishError);
      published = true;
    },
  };
  const producer = { enableLocalValidity: async () => {}, validityStatus: async () => ({ candidate: { id }, finalizedBlockNumber: 4 }),
    status: async () => ({ blockNumber: 6, generation: 5, extendedStateCommitment: '0xhead' }), validityPostingArtifact: async () => posting,
    stableRequestId: () => 'x', proveValidity: async () => {}, validityFinalizeArtifact: async () => ({ validityMleJson: 'proof' }),
    acknowledgeValidity: async () => {},
  };
  const module = { exports: {} };
  const armTimer = timers ? (fn, ms) => { timers.push({ ms, fn }); return {}; } : setTimeout;
  vm.runInNewContext(source, { module, process, console: { log() {}, error() {} }, setTimeout: armTimer, require(name) {
    if (name === 'fs') return { existsSync: file => settlement && file.endsWith('settlement.json') };
    if (name === './cli') return cli;
    if (name === './block-producer') return producer;
    if (name === './validity-deployment') return { exportedConfig: () => '/pinned-config.json' };
    return require(name);
  } });
  return { run: () => module.exports.publish(7), scan: () => module.exports.frozenChannelsInCandidate(7, posting), casts, state: () => ({ published }),
    id, publishes: () => publishes, withheld: () => plain(module.exports.withheldCandidate(7)), written };
}
// Let the promise chain of a fired watch (publish queue -> publish -> acknowledgement) settle.
const settle = async () => { for (let i = 0; i < 50; i++) await new Promise(resolve => setImmediate(resolve)); };

test('a candidate carrying a frozen channel sub-block is refused before any L1 transaction', async () => {
  const r = runner({ l1: { 7: { manager: MANAGER_A, frozen: 1 } } });
  await assert.rejects(r.run(), (error) => {
    assert.equal(error.code, 'VALIDITY_CANDIDATE_CONTAINS_FROZEN_CHANNEL_BLOCK');
    assert.match(error.message, /can never post: channel 7 is frozen on L1 \(ChannelExitAlreadyFrozen; blocks 5\)/);
    assert.match(error.message, /cancel the pending close/);
    assert.deepEqual(plain(error.frozenChannels), [{ channelId: 7, blocks: [5], state: 'frozen', revert: 'ChannelExitAlreadyFrozen', frozenGeneration: '1' }]);
    return true;
  });
  assert.deepEqual(r.state(), { published: false });
  // Channel 9 is unbound: only its manager binding is read, never its freeze state.
  assert.deepEqual(r.casts.filter(c => c[2] === '9').map(c => c[1]), ['managerOfChannel(uint32)(address)']);
});

test('an exited channel is reported as permanently unpostable', async () => {
  const exit = '0x' + 'ab'.repeat(32);
  const r = runner({ l1: { 7: { manager: MANAGER_A, exited: exit, frozen: 3 } }, subBlocks: [{ channelId: 9 }, { channelId: 7 }, { channelId: 7 }] });
  const stuck = r.scan();
  assert.deepEqual(plain(stuck), [{ channelId: 7, blocks: [6, 7], state: 'exited', revert: 'ChannelAlreadyExited', materializedChannelExit: exit }]);
  await assert.rejects(r.run(), /permanently unpostable/);
  assert.deepEqual(r.state(), { published: false });
});

test('a bound but active channel, or an unbound channel, publishes as before', async () => {
  const active = runner({ l1: { 7: { manager: MANAGER_A } } });
  assert.deepEqual(plain(active.scan()), []);
  await active.run();
  assert.deepEqual(active.state(), { published: true });
  const unbound = runner();
  await unbound.run();
  assert.deepEqual(unbound.state(), { published: true });
});

test('without any settlement stack on this rollup nothing is read and publication proceeds', async () => {
  const r = runner({ settlement: false, l1: { 7: { manager: MANAGER_A, frozen: 1 } } });
  await r.run();
  assert.deepEqual(r.casts, []);
  assert.deepEqual(r.state(), { published: true });
});

// Immunefi #105667: `cancelClose` thaws the channel for CLOSE_THAW_SECS so that the block producer
// can post the block the cancelled freeze withheld. That is a fund-safety assumption of the
// Manager, so the relay must do it by itself, not wait for an operator.
test('a candidate withheld by a close freeze is republished by itself once cancelClose thaws the channel', async () => {
  const timers = [], l1 = { 7: { manager: MANAGER_A, frozen: 1 } };
  const r = runner({ l1, timers, thawUntil: 1_900_000_000 });
  await assert.rejects(r.run(), (error) => {
    assert.equal(error.code, 'VALIDITY_CANDIDATE_CONTAINS_FROZEN_CHANNEL_BLOCK');
    assert.match(error.message, /republishes this exact candidate by itself/);
    return true;
  });
  // Refused before any L1 transaction, remembered, and one watch tick armed (no retry loop).
  assert.equal(r.publishes(), 0);
  assert.deepEqual(r.withheld().channels, [7]);
  assert.equal(r.withheld().candidateId, r.id);
  const WATCH_FILE = '/work/producer/wallet-l1-withheld.json'; // survives a relay restart
  assert.deepEqual(r.written[WATCH_FILE].map(w => [w.ch, w.candidateId, w.channels]), [[7, r.id, [7]]]);
  assert.equal(timers.length, 1);
  assert.equal(timers[0].ms, 15_000);

  // Still frozen: the tick only reads the freeze and re-arms itself. Nothing is published.
  timers.shift().fn();
  await settle();
  assert.equal(r.publishes(), 0);
  assert.equal(timers.length, 1);
  assert.equal(timers[0].ms, 15_000);

  // CloseCancelled: the materializer reports the channel unfrozen. The next tick publishes the
  // exact withheld candidate and the watch ends.
  l1[7].frozen = 0;
  timers.shift().fn();
  await settle();
  assert.equal(r.publishes(), 1);
  assert.deepEqual(r.state(), { published: true });
  assert.equal(r.withheld(), null);
  assert.equal(timers.length, 0, 'no timer survives a successful republish');
  assert.deepEqual(r.written[WATCH_FILE], []);
});

test('a channel frozen again before the post landed keeps the watch; a channel that exited ends it', async () => {
  const timers = [], l1 = { 7: { manager: MANAGER_A, frozen: 1 } };
  const r = runner({ l1, timers });
  await assert.rejects(r.run());
  // Thawed at the tick, frozen again by the time the candidate is re-checked for publication.
  let reads = 0;
  Object.defineProperty(l1[7], 'frozen', { get() { reads += 1; return reads === 1 ? 0 : 2; } });
  timers.shift().fn();
  await settle();
  assert.equal(r.publishes(), 0, 'the refusal happens before any L1 transaction');
  assert.deepEqual(r.withheld().channels, [7]);
  assert.equal(timers.length, 1, 'exactly one watch tick stays armed');
  // The close finalized instead of being cancelled: the span is permanently unpostable.
  l1[7].exited = '0x' + 'ab'.repeat(32);
  timers.shift().fn();
  await settle();
  assert.equal(r.withheld(), null);
  assert.equal(timers.length, 0);
  assert.equal(r.publishes(), 0);
});

test('a failed republish inside the thaw is retried at the slower retry interval, never in a tight loop', async () => {
  const timers = [], l1 = { 7: { manager: MANAGER_A, frozen: 1 } };
  // A thaw deadline far in the future: the retry budget is the thaw window.
  const r = runner({ l1, timers, thawUntil: 9_999_999_999, publishError: 'blob transaction underpriced' });
  await assert.rejects(r.run());
  l1[7].frozen = 0;
  timers.shift().fn();
  await settle();
  assert.equal(r.publishes(), 1);
  assert.deepEqual(r.withheld().channels, [7], 'still withheld: the post did not land');
  assert.equal(timers.length, 1);
  assert.equal(timers[0].ms, 60_000, 'one attempt per retry interval');
});
