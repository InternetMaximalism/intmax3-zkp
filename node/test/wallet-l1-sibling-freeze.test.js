'use strict';
// Regression test of hunt-2 T1-1, off-chain half (was the PoC hunt2-poc-T1_1-sibling-freeze).
//
// THE ATTACK. A participant of victim channel 9 freezes it ahead of its signed, journaled block
// B_6 and closes on an older head. The honest answer (cancelClose) thaws channel 9 for 6 h so the
// block producer can post B_6. The attacker also froze a sibling channel 7 (all hers, never
// cancelled) that has a signed sub-block in the same unposted span. Before the fix the relay
// refused the WHOLE candidate while ANY channel in its span was frozen: 0 publish attempts in the
// 1440 watch ticks of the thaw, B_6 never reached L1, and the stale head finalized.
//
// THE SAFE BEHAVIOUR asserted here (real api/lib/wallet-l1.js; `cast`, the producer client and the
// timers are stubbed as in wallet-l1-frozen-channel.test.js):
//   1. With the L1 rule that `recordPost` takes a frozen (not exited) channel's post, the sibling's
//      freeze withholds nothing: its block and then B_6 are published at once, with no watch tick.
//   2. A validity candidate carries one channel's signed sub-block, so the publish step is
//      per channel even against a materializer that refuses frozen posts: a refused sibling
//      journaled BEHIND the victim's block does not delay B_6.
//   3. The one remaining limit, kept visible: a sibling whose post L1 REFUSES (legacy materializer,
//      or a freeze past its post window) and whose block is journaled AHEAD of B_6 still holds
//      B_6, because L1 block numbers are sequential. The relay then names only that sibling.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../../api/lib/wallet-l1.js'), 'utf8');

const ROLLUP = '0x' + '34'.repeat(20), MATERIALIZER = '0x' + '56'.repeat(20);
const MANAGER_Y = '0x' + '78'.repeat(20), MANAGER_B = '0x' + '9a'.repeat(20);
const ZERO_ADDRESS = '0x' + '0'.repeat(40), ZERO_WORD = '0x' + '0'.repeat(64);
const SIBLING = 7, VICTIM = 9;
const plain = value => JSON.parse(JSON.stringify(value));
const candidateId = n => '0x' + String(n).padStart(2, '0').repeat(32);

// `order`: the channels of the two journaled signed blocks 5 and 6, in journal order. The stubbed
// producer behaves like the daemon after hunt-2: one candidate per signed block, the next one
// provable only after the previous one is acknowledged.
function runner({ l1, timers, order, thawUntil = 9_999_999_999, posted = 4 }) {
  const spans = order.map((channelId, i) => ({
    receipt: { candidateId: candidateId(i + 1), initialBlockNumber: 4 + i, finalBlockNumber: 5 + i },
    subBlocks: [{ channelId }],
  }));
  let finalized = 4, pending = null, lastPublished = null;
  const published = [], proved = [];
  const cli = { REPO: '/repo', WORK: '/work', RPC: 'http://localhost:8558', chainId: () => 31337, CHANNELS: [SIBLING, VICTIM],
    rollupOf: () => ROLLUP, wc: (ch, name) => `/work/ch${ch}/` + name, DEVNET_CHAIN_ID: 31337,
    readJson(file) {
      if (file.endsWith('settlement.json')) return { rollup: ROLLUP, manager: MANAGER_B, close_funding_materializer: MATERIALIZER };
      if (file.endsWith('wallet-l1.json')) return { validityConfig: '/pinned-config.json' };
      if (file.endsWith('wallet_validity_receipt.json')) return { candidateId: lastPublished, transactionHash: 'tx' };
      throw new Error('unexpected read ' + file);
    },
    writeJson() {},
    sh(bin, args) {
      if (bin === 'cast' && args[0] === 'call') {
        if (args[2].startsWith('closeThawUntil')) return String(thawUntil) + '\n';
        if (args[2].startsWith('blockNumber')) return String(posted) + '\n';
        const answers = l1[Number(args[3])] || {};
        if (args[2].startsWith('recordPost')) {
          if (answers.frozen && answers.postRefused) throw Object.assign(new Error('cast call failed'), { stderr: 'execution reverted, data: "0x13d6fe1a"' });
          return '0x\n';
        }
        if (args[2].startsWith('managerOfChannel')) return (answers.manager || ZERO_ADDRESS) + '\n';
        if (args[2].startsWith('materializedChannelExit')) return (answers.exited || ZERO_WORD) + '\n';
        if (args[2].startsWith('frozenGeneration')) return String(answers.frozen || 0) + '\n';
      }
      return '';
    },
    async cliAsync() { lastPublished = pending.receipt.candidateId; published.push(Number(pending.subBlocks[0].channelId)); },
  };
  const producer = { enableLocalValidity: async () => {},
    validityStatus: async () => ({ candidate: pending ? pending.receipt : null, finalizedBlockNumber: finalized }),
    status: async () => ({ blockNumber: 4 + spans.length, generation: 9, extendedStateCommitment: '0xhead' }),
    stableRequestId: (kind, body) => kind + ':' + JSON.stringify(body),
    proveValidity: async (id) => {
      assert.equal(pending, null, 'one candidate at a time');
      pending = spans[finalized - 4]; proved.push(id);
    },
    validityPostingArtifact: async () => pending,
    validityFinalizeArtifact: async () => ({ validityMleJson: 'proof' }),
    acknowledgeValidity: async (_request, id) => {
      assert.equal(id, pending.receipt.candidateId);
      finalized = pending.receipt.finalBlockNumber; pending = null;
    },
  };
  const module = { exports: {} };
  vm.runInNewContext(source, { module, process, console: { log() {}, error() {} },
    setTimeout: (fn, ms) => { timers.push({ ms, fn }); return {}; }, require(name) {
      if (name === 'fs') return { existsSync: file => file.endsWith('settlement.json') };
      if (name === './cli') return cli;
      if (name === './block-producer') return producer;
      if (name === './validity-deployment') return { exportedConfig: () => '/pinned-config.json' };
      return require(name);
    } });
  return { run: () => module.exports.publish(VICTIM), published, proved, finalized: () => finalized,
    withheld: () => plain(module.exports.withheldCandidate(VICTIM)) };
}
const settle = async () => { for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve)); };

test('T1-1: a frozen sibling ahead of the victim\'s block no longer keeps it off L1 (L1 takes frozen posts)', async () => {
  const timers = [];
  // The sibling is frozen for good by the attacker; the victim's close was cancelled (thawed).
  const l1 = { [SIBLING]: { manager: MANAGER_Y, frozen: 1 }, [VICTIM]: { manager: MANAGER_B, frozen: 0 } };
  const r = runner({ l1, timers, order: [SIBLING, VICTIM] });
  await r.run();
  // Before the fix: 0 publish attempts over the whole 6 h thaw. Now: both blocks, in one request.
  assert.deepEqual(r.published, [SIBLING, VICTIM], 'the sibling\'s block posts, then B_6');
  assert.equal(r.finalized(), 6, 'B_6 is posted and finalized inside the thaw');
  assert.equal(r.proved.length, 2, 'one validity candidate per signed block');
  assert.notEqual(r.proved[0], r.proved[1], 'each candidate has its own request id');
  assert.equal(r.withheld(), null);
  assert.equal(timers.length, 0, 'nothing waits for a watch tick');
});

test('T1-1: the victim\'s block posts even while the victim itself is still frozen (no cancel, no thaw needed)', async () => {
  const timers = [];
  const l1 = { [SIBLING]: { manager: MANAGER_Y, frozen: 1 }, [VICTIM]: { manager: MANAGER_B, frozen: 2 } };
  const r = runner({ l1, timers, order: [SIBLING, VICTIM] });
  await r.run();
  assert.deepEqual(r.published, [SIBLING, VICTIM]);
  assert.equal(r.finalized(), 6);
  assert.equal(timers.length, 0);
});

test('T1-1: a sibling L1 refuses, journaled BEHIND the victim, does not delay the victim\'s block', async () => {
  const timers = [];
  const l1 = { [SIBLING]: { manager: MANAGER_Y, frozen: 1, postRefused: true }, [VICTIM]: { manager: MANAGER_B, frozen: 0 } };
  const r = runner({ l1, timers, order: [VICTIM, SIBLING] });
  // Before the fix both blocks were one candidate, refused whole. Now B_6 (here block 5) is its
  // own candidate and is published; only the sibling's candidate is withheld.
  await assert.rejects(r.run(), (error) => {
    assert.equal(error.code, 'VALIDITY_CANDIDATE_CONTAINS_FROZEN_CHANNEL_BLOCK');
    assert.deepEqual(plain(error.frozenChannels).map(s => [s.channelId, s.blocks, s.state]), [[SIBLING, [6], 'frozen']]);
    return true;
  });
  assert.deepEqual(r.published, [VICTIM]);
  assert.equal(r.finalized(), 5, 'the victim\'s block is on L1 and finalized');
  assert.deepEqual(r.withheld().channels, [SIBLING]);
});

test('T1-1 remaining limit: a sibling L1 REFUSES, journaled AHEAD of the victim, still holds it (sequential L1 blocks)', async () => {
  const timers = [];
  const l1 = { [SIBLING]: { manager: MANAGER_Y, frozen: 1, postRefused: true }, [VICTIM]: { manager: MANAGER_B, frozen: 0 } };
  const r = runner({ l1, timers, order: [SIBLING, VICTIM] });
  await assert.rejects(r.run(), (error) => {
    assert.equal(error.code, 'VALIDITY_CANDIDATE_CONTAINS_FROZEN_CHANNEL_BLOCK');
    // Only the sibling is named: the victim's block is not in this candidate at all.
    assert.deepEqual(plain(error.frozenChannels).map(s => [s.channelId, s.blocks]), [[SIBLING, [5]]]);
    return true;
  });
  assert.deepEqual(r.published, []);
  assert.deepEqual(r.withheld().channels, [SIBLING]);
  // The watch keeps its cadence and publishes nothing while L1 refuses...
  for (let tick = 0; tick < 5; tick++) {
    assert.equal(timers.length, 1);
    assert.equal(timers[0].ms, 15_000);
    timers.shift().fn();
    await settle();
  }
  assert.deepEqual(r.published, []);
  // ...and the moment the sibling's freeze lifts, both blocks go out without an operator.
  l1[SIBLING].frozen = 0;
  timers.shift().fn();
  await settle();
  assert.deepEqual(r.published, [SIBLING, VICTIM]);
  assert.equal(r.finalized(), 6);
  assert.equal(r.withheld(), null);
});

// Rehearsal 2026-12-20: the publisher stopped after block 5 was posted and finalized on L1 and
// before the producer was told; then the block's channel exited. The pending candidate holds no
// sub-block L1 would take again, so it is finished (acknowledged) and the next block is published.
test('a candidate already on L1 is finished even though its channel has exited since', async () => {
  const timers = [];
  const l1 = { [SIBLING]: { manager: MANAGER_Y, frozen: 1, exited: '0x' + 'ab'.repeat(32) }, [VICTIM]: { manager: MANAGER_B, frozen: 0 } };
  const r = runner({ l1, timers, order: [SIBLING, VICTIM], posted: 5 });
  await r.run();
  assert.deepEqual(r.published, [SIBLING, VICTIM]);
  assert.equal(r.finalized(), 6);
  assert.equal(r.withheld(), null);
});

test('T1-1: an exited sibling ahead of the victim is a permanent stop, reported as such and not watched', async () => {
  const timers = [];
  const l1 = { [SIBLING]: { manager: MANAGER_Y, frozen: 1, exited: '0x' + 'ab'.repeat(32) }, [VICTIM]: { manager: MANAGER_B, frozen: 0 } };
  const r = runner({ l1, timers, order: [SIBLING, VICTIM] });
  await assert.rejects(r.run(), (error) => {
    assert.equal(error.code, 'VALIDITY_CANDIDATE_CONTAINS_EXITED_CHANNEL_BLOCK');
    assert.match(error.message, /permanently unpostable/);
    assert.match(error.message, /producer-admission/);
    return true;
  });
  assert.deepEqual(r.published, []);
  assert.equal(r.withheld(), null);
  assert.equal(timers.length, 0);
});
