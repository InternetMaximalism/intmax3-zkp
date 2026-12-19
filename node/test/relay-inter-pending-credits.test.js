'use strict';
// The relay's part of the two-phase inter-channel transfer (2026-12-18): a credit is imported by
// the DESTINATION after the source block is posted on L1. The relay (a) tries right after the
// block's publication and on its sweep, under the destination's lock only, (b) tells a wallet
// which incoming transfers are still pending, without amounts, and (c) names as "holding the
// channel" only credits the destination has already signed.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-relay.js'), 'utf8');
const slice = (from, to) => {
  const start = source.indexOf(from), end = source.indexOf(to, start);
  assert.ok(start >= 0 && end > start, `relay source has ${from}`);
  return source.slice(start, end);
};

const CREDITS = [
  { txHash: '0xaa', sourceChannelId: 7, recipientSlot: 1, status: 'awaiting_post', createdAt: 1, packaged: true, handoff: { blockReceipt: { blockNumber: 5 }, secret: 'not for clients' } },
  { txHash: '0xbb', sourceChannelId: 9, recipientSlot: 2, status: 'importing', createdAt: 2, packaged: false, handoff: {} },
];

test('GET /api/inter/pending lists incoming credits as a public summary only', () => {
  let handler;
  const ctx = {
    app: { get: (_url, h) => { handler = h; } }, reqChannel: () => 8,
    pendingInterTransfer: () => null, pendingInterCredits: (ch) => { assert.equal(ch, 8); return CREDITS; },
  };
  vm.createContext(ctx);
  vm.runInContext(slice("app.get('/api/inter/pending'", "app.post('/api/inter/send'"), ctx);
  let body;
  handler({ query: { channel: '8' } }, { json: (b) => { body = b; } });
  assert.equal(body.pending, false);
  assert.deepEqual(JSON.parse(JSON.stringify(body.incomingCredits)), [
    { txHash: '0xaa', sourceChannelId: 7, recipientSlot: 1, status: 'awaiting_post', createdAt: 1 },
    { txHash: '0xbb', sourceChannelId: 9, recipientSlot: 2, status: 'importing', createdAt: 2 },
  ]);
  assert.equal(JSON.stringify(body).includes('not for clients'), false, 'no handoff internals reach a client');
});

test('only a credit the destination already signed is named as holding the channel', () => {
  const ctx = { pendingInterCredits: () => CREDITS };
  vm.createContext(ctx);
  vm.runInContext(slice('function kitPendingHint(ch) {', '// Balance-refresh:'), ctx);
  const hint = vm.runInContext('kitPendingHint(8)', ctx);
  assert.equal(hint.kitPending, true);
  assert.deepEqual(JSON.parse(JSON.stringify(hint.blockingTransfers)), [{ sourceChannel: 9, txHash: '0xbb', createdAt: 2 }]);
  // A credit that only waits for its source block does not hold the channel at all.
  ctx.pendingInterCredits = () => [CREDITS[0]];
  const none = vm.runInContext('kitPendingHint(8)', ctx);
  assert.deepEqual(JSON.parse(JSON.stringify(none.blockingTransfers)), []);
  assert.match(none.hint, /no exit-kit receipt/);
});

test('phase 2 runs under the destination lock only, and not at all when nothing is pending', async () => {
  const locked = [], completed = [];
  let pending = [];
  const ctx = {
    console: { log() {}, error() {} },
    pendingInterCredits: () => pending,
    completePendingInterCredits: async (ch) => { completed.push(ch); return [{ txHash: '0xaa', status: 'awaiting_post' }]; },
    withLock: async (ch, fn) => { locked.push(ch); return fn(); },
  };
  vm.createContext(ctx);
  vm.runInContext(slice('async function importPendingInterCreditsLocked(ch) {', 'const INTER_RESUME_MS'), ctx);
  assert.equal((await vm.runInContext('importPendingInterCreditsLocked(8)', ctx)).length, 0);
  assert.deepEqual([locked, completed], [[], []], 'no lock is taken for an empty queue');
  pending = [CREDITS[0]];
  const results = await vm.runInContext('importPendingInterCreditsLocked(8)', ctx);
  assert.deepEqual(JSON.parse(JSON.stringify(results)), [{ txHash: '0xaa', status: 'awaiting_post' }]);
  assert.deepEqual([locked, completed], [[8], [8]], 'exactly the destination is locked');
  // The hook the send hands to the shared module imports for the destination it is given.
  await vm.runInContext('interSendHooks.onSourceBlockPublished(8)', ctx);
  assert.deepEqual([locked, completed], [[8, 8], [8, 8]]);
});
