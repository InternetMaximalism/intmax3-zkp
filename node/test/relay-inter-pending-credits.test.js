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
    isDevnet: () => true, process, producer: {},
  };
  vm.createContext(ctx);
  vm.runInContext(slice('async function importPendingInterCreditsLocked(ch, options) {', 'const INTER_RESUME_MS'), ctx);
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

// ── hunt-3 H5-07 / H5-02 / H5-06 (relay side) ──────────────────────────────────────────────────
const capabilityHelpers = slice('let settlementReadiness', 'fs.mkdirSync(WORK');
function interSendRelay({ devnet, withheld = null }) {
  const handlers = {}, touched = [];
  const ctx = {
    isDevnet: () => devnet, relayChainId: () => (devnet ? 31337 : 11155111), process, setTimeout, CHANNELS: [7, 8],
    validityDeployment: {}, console: { log() {}, error() {} },
    app: { post: (p, h) => { handlers[p] = h; } },
    reqChannel: () => 7,
    require: (name) => { assert.match(name, /wallet-l1$/); return { withheldCandidate: (ch) => { touched.push('withheld:' + ch); return withheld; } }; },
    resumePendingInterTransferLocked: async () => { touched.push('resume'); return null; },
    withInterLocks: async () => { touched.push('lock'); },
    sendRouteError() {}, interChannelSend: async () => ({ status: 200, body: {} }), fullDebitPayload: (_ch, p) => p,
    interSendHooks: {}, delegateInterBody: (b) => b,
  };
  vm.createContext(ctx);
  vm.runInContext(capabilityHelpers + slice("app.post('/api/inter/send'", '// ─── A-3 close lifecycle'), ctx);
  const send = async () => {
    let status = 200, body = null;
    handlers['/api/inter/send']({ query: { channel: '7' }, body: { transferDescriptor: { destinationChannelId: 8 } } },
      { status(n) { status = n; return this; }, json(b) { body = b; } });
    await new Promise(resolve => setImmediate(resolve));
    return { status, body };
  };
  return { ctx, send, touched };
}

test('H5-07: off the devnet an inter-channel send is refused before any lock while its block cannot be posted', async () => {
  // Validity publication not verified / not configured.
  let r = interSendRelay({ devnet: false });
  let out = await r.send();
  assert.deepEqual([out.status, out.body.code], [501, 'NOT_AVAILABLE']);
  assert.match(out.body.error, /Nothing was signed or sent/);
  assert.deepEqual(r.touched, []);
  // Configured, but the operator cannot fund posts.
  r = interSendRelay({ devnet: false });
  vm.runInContext("settlementReadiness = { ok: true, record: {} }; validityConfigured = true; settlementFunding = { ok: false, reason: 'the operator has 0 ETH' };", r.ctx);
  out = await r.send();
  assert.equal(out.status, 501);
  assert.match(out.body.error, /the operator has 0 ETH/);
  assert.deepEqual(r.touched, []);
  // Funded, but this channel's candidate is withheld from L1.
  r = interSendRelay({ devnet: false, withheld: { candidateId: '0xc1', channels: [9], since: 1 } });
  vm.runInContext('settlementReadiness = { ok: true, record: {} }; validityConfigured = true; settlementFunding = { ok: true };', r.ctx);
  out = await r.send();
  assert.deepEqual([out.status, out.body.code, out.body.capability], [501, 'NOT_AVAILABLE', 'interChannelSend']);
  assert.match(out.body.error, /0xc1/);
  assert.deepEqual(r.touched, ['withheld:7']);
  // Everything in place: the send runs.
  r = interSendRelay({ devnet: false });
  vm.runInContext('settlementReadiness = { ok: true, record: {} }; validityConfigured = true; settlementFunding = { ok: true };', r.ctx);
  await r.send();
  assert.deepEqual(r.touched, ['withheld:7', 'resume', 'lock']);
});

test('H5-07: the devnet relay sends without a publication check', async () => {
  const r = interSendRelay({ devnet: true });
  await r.send();
  assert.deepEqual(r.touched, ['resume', 'lock']);
});

test('H5-02: off the devnet a new debit is refused with 429 above the unpublished-block bound', async () => {
  const run = async ({ devnet = false, head, finalized, env = {} }) => {
    const ctx = {
      console: { log() {}, error() {} }, process: { env }, isDevnet: () => devnet,
      pendingInterCredits: () => [], completePendingInterCredits: async () => [], withLock: async (_ch, fn) => fn(),
      producer: { status: async () => ({ blockNumber: head }), validityStatus: async () => ({ finalizedBlockNumber: finalized }) },
    };
    vm.createContext(ctx);
    vm.runInContext(slice('async function importPendingInterCreditsLocked(ch, options) {', 'const INTER_RESUME_MS'), ctx);
    return vm.runInContext('interSendHooks.admitNewTransfer(7)', ctx);
  };
  assert.equal(await run({ head: 116, finalized: 100 }), null, 'a backlog of 16 is admitted');
  const refused = await run({ head: 117, finalized: 100 });
  assert.deepEqual([refused.status, refused.body.code], [429, 'PUBLICATION_BACKLOG']);
  assert.match(refused.body.error, /Nothing was signed or sent/);
  assert.equal((await run({ head: 103, finalized: 100, env: { INTMAX_INTER_MAX_UNPUBLISHED_BLOCKS: '2' } })).status, 429, 'the bound is env-overridable');
  assert.equal((await run({ head: 5, finalized: undefined })).status, 429, 'an unreadable cursor is refused, not admitted');
  assert.equal(await run({ devnet: true, head: 500, finalized: 0 }), null, 'the devnet has no finality queue');
});

test('H5-06: the periodic sweep asks for the backed-off, L1-gated import; the publication hook does not', async () => {
  const seen = [];
  const ctx = {
    console: { log() {}, error() {} }, process, isDevnet: () => true, producer: {}, CHANNELS: [8],
    burnOperations: { pending: () => false }, resumePendingInterTransferLocked: async () => null,
    pendingInterCredits: () => [{}], completePendingInterCredits: async (ch, options) => { seen.push(options); return []; },
    withLock: async (_ch, fn) => fn(),
  };
  vm.createContext(ctx);
  vm.runInContext(slice('async function importPendingInterCreditsLocked(ch, options) {', '// Ops: (re)archive'), ctx);
  await vm.runInContext('sweepPendingInterTransfers()', ctx);
  await vm.runInContext('interSendHooks.onSourceBlockPublished(8)', ctx);
  assert.deepEqual(JSON.parse(JSON.stringify(seen[0])), { sweep: true });
  assert.equal(seen[1], undefined);
});
