'use strict';
// Immunefi #105082 (fix agent L): the JS side of the signed-head late-incoming claim.
//   * api/lib/late-incoming-head.js mirrors CloseFundingMaterializer._requireLateRecipientHead;
//   * the relay's /api/late-incoming/{prepare,claim} read `rollup.channelMemberSetCommitment`
//     and refuse a signed head of any other member set locally, before the daemon proves and
//     before anything is sent; a binding that opens the closed head stays a closed-head claim;
//   * api/lib/block-producer.js forwards the binding to the daemon.
// And Immunefi #104962 follow-up: api/routes/close.js answers "the posted head's block is not
// finalized yet" with 409 + Retry-After instead of a generic 500.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const Module = require('module');
const lateIncomingHead = require('../../api/lib/late-incoming-head');
const { NOT_CLOSED_HEAD, NOT_REGISTERED_MEMBER_SET, bindingClaimHead, requireLateRecipientHead } = lateIncomingHead;
const { AWAITING_FINALIZATION } = require('../../api/lib/posted-head-close');

const word = (byte) => `0x${byte.repeat(32)}`;
const CLOSED_H1 = word('c1');
const SIGNED_H1 = word('53');
const REGISTERED = word('aa');
const OTHER_SET = word('bb');
const ZERO = word('00');
const neverRead = () => { throw new Error('the registered member set must not be read for a closed-head claim'); };
const refusal = (fn) => { try { fn(); } catch (e) { return e; } return null; };
// Values built inside the relay sandbox have another realm's prototypes.
const plain = (value) => JSON.parse(JSON.stringify(value));

// ── api/lib/late-incoming-head.js ───────────────────────────────────────────────────────────
test('a closed-head claim must open the closed head and never consults the member set', () => {
  const l1 = { finalBalanceStateH1: CLOSED_H1, registeredMemberSetCommitment: neverRead };
  assert.equal(requireLateRecipientHead({ headBalanceStateH1: CLOSED_H1, signedHeadMemberSet: null }, l1), 'closedHead');
  assert.equal(requireLateRecipientHead({ headBalanceStateH1: CLOSED_H1.toUpperCase().replace('0X', '0x') }, l1), 'closedHead');
  // Limbs 58..66 all zero are the closed-head encoding.
  assert.equal(requireLateRecipientHead({ headBalanceStateH1: CLOSED_H1, signedHeadMemberSet: ZERO }, l1), 'closedHead');
  const e = refusal(() => requireLateRecipientHead({ headBalanceStateH1: SIGNED_H1, signedHeadMemberSet: null }, l1));
  assert.equal(e.status, 409);
  assert.equal(e.code, NOT_CLOSED_HEAD);
  assert.match(e.message, /finalizedBalanceStateH1/);
});

test('a signed-head claim is admitted only for the registered member set', () => {
  let reads = 0;
  const l1 = (registered) => ({ finalBalanceStateH1: CLOSED_H1, registeredMemberSetCommitment: () => { reads += 1; return registered; } });
  // The H1 is not compared with the closed head: that is the point of the mode.
  assert.equal(requireLateRecipientHead({ headBalanceStateH1: SIGNED_H1, signedHeadMemberSet: REGISTERED }, l1(REGISTERED)), 'signedHead');
  assert.equal(reads, 1);
  const wrong = refusal(() => requireLateRecipientHead({ headBalanceStateH1: SIGNED_H1, signedHeadMemberSet: OTHER_SET }, l1(REGISTERED)));
  assert.equal(wrong.status, 409);
  assert.equal(wrong.code, NOT_REGISTERED_MEMBER_SET);
  assert.ok(wrong.message.includes(OTHER_SET) && wrong.message.includes(REGISTERED));
  const unregistered = refusal(() => requireLateRecipientHead({ headBalanceStateH1: SIGNED_H1, signedHeadMemberSet: REGISTERED }, l1(ZERO)));
  assert.equal(unregistered.code, NOT_REGISTERED_MEMBER_SET);
  for (const malformed of ['0x12', 7, `${REGISTERED}00`]) {
    const e = refusal(() => requireLateRecipientHead({ headBalanceStateH1: SIGNED_H1, signedHeadMemberSet: malformed }, l1(REGISTERED)));
    assert.equal(e.status, 400);
  }
});

test('the claim head is read from the binding: closed head when it opens it, else its signed head', () => {
  const closed = { headBalanceStateH1: CLOSED_H1, signedHead: null };
  assert.deepEqual(bindingClaimHead(closed, CLOSED_H1), { headBalanceStateH1: CLOSED_H1, signedHeadMemberSet: null });
  // A signed-head proof attached to a binding that opens the closed head is not used.
  const both = { headBalanceStateH1: CLOSED_H1, signedHead: { memberSetCommitment: OTHER_SET } };
  assert.equal(bindingClaimHead(both, CLOSED_H1).signedHeadMemberSet, null);
  const signed = { headBalanceStateH1: SIGNED_H1, signedHead: { memberSetCommitment: REGISTERED } };
  assert.deepEqual(bindingClaimHead(signed, CLOSED_H1), { headBalanceStateH1: SIGNED_H1, signedHeadMemberSet: REGISTERED });
  const bare = refusal(() => bindingClaimHead({ headBalanceStateH1: SIGNED_H1, signedHead: null }, CLOSED_H1));
  assert.equal(bare.status, 409);
  assert.equal(bare.code, NOT_CLOSED_HEAD);
  assert.equal(refusal(() => bindingClaimHead(null, CLOSED_H1)).status, 400);
  assert.equal(refusal(() => bindingClaimHead({ headBalanceStateH1: 'nope' }, CLOSED_H1)).status, 400);
});

// ── hosting/wallet/wallet-relay.js: the two late-incoming routes, in a sandbox ─────────────────
const relaySource = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-relay.js'), 'utf8');
const slice = (from, to) => {
  const start = relaySource.indexOf(from), end = relaySource.indexOf(to, start);
  assert.ok(start >= 0 && end > start, `relay source has ${from}`);
  return relaySource.slice(start, end);
};
// (with the resend guard the claim routes share, J1-06)
const routes = slice('const LATE_RESEND_MS', "app.post('/api/late-deposit/claim'")
  + slice('function lateIncomingBadRequest(', '// GET /api/settlement?channel=N');
const NULLIFIER = word('ee');
const START = word('5a');
const CLOSE = word('c0');
const DESCRIPTOR = { destinationChannelId: 7, sourceChannelId: 5 };

// `registered`: what L1 answers for rollup.channelMemberSetCommitment. `cliBinding`: what
// `channel_member late-incoming-binding` writes. `proved`: the daemon's prepared claim.
function relay({ registered = REGISTERED, cliBinding = null, proved = null, nullifierUsed = false, isStart = true, stored = null } = {}) {
  const handlers = new Map();
  const calls = { cli: [], daemon: [], memberSetReads: 0, sent: [], written: [] };
  const files = new Map(stored ? [[`ch7/late_incoming_${NULLIFIER}.json`, JSON.stringify(stored)]] : []);
  const context = {
    manager: '0xmanager', materializer: '0xmaterializer', closeIntentDigest: CLOSE,
    finalBalanceStateH1: CLOSED_H1, finalizedSettledTxChain: word('7c'),
    isLateClaimStart: () => isStart, nullifierUsed: () => nullifierUsed,
    registeredMemberSetCommitment: () => { calls.memberSetReads += 1; return registered; },
  };
  const ctx = {
    app: { post: (url, handler) => handlers.set(url, handler) },
    reqChannel: () => 7, CHANNELS: [5, 7], process, crypto: require('node:crypto'), path: require('node:path'), lateIncomingHead, console: { error() {}, log() {} },
    sendRouteError: (res, e) => res.status(e.status || 500).json({ error: e.message, ...(e.code ? { code: e.code } : {}) }),
    lateClaimContext: () => context,
    lateClaimStart: async () => ({ starts: [{ commitment: START }], start: { commitment: START } }),
    lateClaimStartNotAttested: () => new Error('not attested'),
    withLock: (_ch, fn) => Promise.resolve().then(fn),
    wc: (ch, name) => `ch${ch}/${name}`,
    fs: {
      writeFileSync: (file, text) => files.set(file, text),
      readFileSync: (file) => { if (!files.has(file)) throw new Error(`ENOENT ${file}`); return files.get(file); },
      existsSync: (file) => files.has(file),
      rmSync: (file) => files.delete(file),
    },
    cli: (ch, argv) => {
      calls.cli.push(argv);
      assert.equal(argv[0], 'late-incoming-binding');
      assert.deepEqual(JSON.parse(files.get(`ch${ch}/${argv[1]}`)), DESCRIPTOR);
      files.set(`ch${ch}/${argv[4]}`, JSON.stringify(cliBinding));
      return '';
    },
    producer: {
      liveSendArtifact: async (source, id) => ({ fetchedFrom: source, id }),
      livePrepareLateIncoming: async (ch, body) => { calls.daemon.push(body); return proved; },
    },
    writePrivateJsonAtomic: (file, value) => { calls.written.push({ file, value }); files.set(file, JSON.stringify(value)); },
    sendMaterializerProofCall: (materializer, manager, signature, proof) => { calls.sent.push({ materializer, manager, signature, proof }); return { txHash: '0xtx', status: '0x1' }; },
  };
  vm.createContext(ctx);
  vm.runInContext(routes, ctx);
  const invoke = (url, body) => new Promise((resolve) => {
    let status = 200;
    handlers.get(url)({ body, query: { channel: '7' } }, { status(code) { status = code; return this; }, json(payload) { resolve({ status, body: JSON.parse(JSON.stringify(payload)) }); } });
  });
  return { invoke, calls, files };
}
const statement = (h1) => ({ finalBalanceStateH1: h1, receiveNullifier: NULLIFIER, previousBalanceCommitment: START, closeIntentDigest: CLOSE, recipient: '0xdel' });
const signedBinding = (memberSet) => ({ headBalanceStateH1: SIGNED_H1, signedHead: { memberSetCommitment: memberSet, stateDigest: word('d3') } });
const signedClaim = (memberSet) => ({ recipientHead: 'signedHead', prepared: { statement: statement(SIGNED_H1), signedHeadMemberSet: memberSet, compactProof: [1, 2, 3] } });
const closedClaim = () => ({ recipientHead: 'closedHead', prepared: { statement: statement(CLOSED_H1), compactProof: [4, 5] } });

test('prepare: a payee without a slot in the closed head gets a signed-head claim bound to the registered member set', async () => {
  const r = relay({ cliBinding: signedBinding(REGISTERED), proved: signedClaim(REGISTERED) });
  const out = await r.invoke('/api/late-incoming/prepare', { transferDescriptor: DESCRIPTOR, producerRequestId: 'req-1' });
  assert.equal(out.status, 200, JSON.stringify(out.body));
  assert.equal(out.body.recipientHead, 'signedHead');
  assert.equal(out.body.signedHeadMemberSet, REGISTERED);
  // The CLI is told the closed head as L1 has it and chooses the head itself (no head named).
  assert.deepEqual(plain(r.calls.cli[0].slice(2, 4)), [CLOSE, CLOSED_H1]);
  assert.equal(r.calls.cli[0].length, 5);
  // The daemon gets the binding and the L1 commitment; L1 was read once.
  assert.equal(r.calls.daemon.length, 1);
  assert.equal(r.calls.daemon[0].registeredMemberSetCommitment, REGISTERED);
  assert.deepEqual(plain(r.calls.daemon[0].recipientBinding), signedBinding(REGISTERED));
  assert.deepEqual(plain(r.calls.daemon[0].sourceArtifact), { fetchedFrom: 5, id: 'req-1' });
  assert.equal(r.calls.daemon[0].startCommitment, START);
  assert.equal(r.calls.memberSetReads, 1);
  assert.equal(r.calls.written[0].file, `ch7/late_incoming_${NULLIFIER}.json`);
  assert.equal(r.calls.written[0].value.registeredMemberSetCommitment, REGISTERED);
  // The CLI's temporary descriptor and binding files are removed.
  assert.deepEqual([...r.files.keys()], [`ch7/late_incoming_${NULLIFIER}.json`]);
});

test('prepare: a signed head of another member set is refused locally, before the daemon proves', async () => {
  const r = relay({ cliBinding: signedBinding(OTHER_SET), proved: signedClaim(OTHER_SET) });
  const out = await r.invoke('/api/late-incoming/prepare', { transferDescriptor: DESCRIPTOR, sourceArtifact: { any: 1 } });
  assert.equal(out.status, 409);
  assert.equal(out.body.code, NOT_REGISTERED_MEMBER_SET);
  assert.ok(out.body.error.includes(OTHER_SET) && out.body.error.includes(REGISTERED));
  assert.equal(r.calls.daemon.length, 0);
  assert.equal(r.calls.written.length, 0);
  // Same for a binding supplied by the payee's own wallet.
  const supplied = relay({ proved: signedClaim(OTHER_SET) });
  const refused = await supplied.invoke('/api/late-incoming/prepare', { transferDescriptor: DESCRIPTOR, sourceArtifact: { any: 1 }, binding: signedBinding(OTHER_SET) });
  assert.equal(refused.body.code, NOT_REGISTERED_MEMBER_SET);
  assert.equal(supplied.calls.cli.length, 0);
  assert.equal(supplied.calls.daemon.length, 0);
});

test('prepare: a binding that opens the closed head stays a closed-head claim', async () => {
  const r = relay({ registered: OTHER_SET, cliBinding: { headBalanceStateH1: CLOSED_H1, signedHead: null }, proved: closedClaim() });
  const out = await r.invoke('/api/late-incoming/prepare', { transferDescriptor: DESCRIPTOR, sourceArtifact: { any: 1 } });
  assert.equal(out.status, 200, JSON.stringify(out.body));
  assert.equal(out.body.recipientHead, 'closedHead');
  assert.equal('signedHeadMemberSet' in out.body, false);
  assert.equal('registeredMemberSetCommitment' in r.calls.daemon[0], false);
  assert.equal(r.calls.memberSetReads, 0);
});

test('prepare: a named signed head is passed to the CLI; a proved claim of another mode or head is not stored', async () => {
  const named = relay({ cliBinding: signedBinding(REGISTERED), proved: signedClaim(REGISTERED) });
  await named.invoke('/api/late-incoming/prepare', { transferDescriptor: DESCRIPTOR, sourceArtifact: {}, signedHead: word('d3') });
  assert.equal(named.calls.cli[0][5], word('d3'));
  const bad = await relay().invoke('/api/late-incoming/prepare', { transferDescriptor: DESCRIPTOR, sourceArtifact: {}, signedHead: 'v3' });
  assert.equal(bad.status, 400);

  // The daemon answers a closed-head statement over an H1 that is not the closed head's.
  const drift = relay({ cliBinding: signedBinding(REGISTERED), proved: { recipientHead: 'closedHead', prepared: { statement: statement(SIGNED_H1), compactProof: [] } } });
  const out = await drift.invoke('/api/late-incoming/prepare', { transferDescriptor: DESCRIPTOR, sourceArtifact: {} });
  assert.equal(out.status, 409);
  assert.equal(out.body.code, NOT_CLOSED_HEAD);
  assert.equal(drift.calls.written.length, 0);

  const other = await relay().invoke('/api/late-incoming/prepare', { transferDescriptor: { destinationChannelId: 8 }, sourceArtifact: {} });
  assert.equal(other.status, 400);
  const noSource = await relay({ cliBinding: signedBinding(REGISTERED) }).invoke('/api/late-incoming/prepare', { transferDescriptor: DESCRIPTOR });
  assert.equal(noSource.status, 400);
});

test('claim: the L1 head rule is re-read before sending, and nothing is sent when it fails', async () => {
  const stored = (prepared) => ({ channel: 7, manager: '0xmanager', materializer: '0xmaterializer', prepared });
  const ok = relay({ stored: stored(signedClaim(REGISTERED).prepared) });
  const sent = await ok.invoke('/api/late-incoming/claim', { nullifier: NULLIFIER });
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  assert.equal(sent.body.recipientHead, 'signedHead');
  assert.equal(ok.calls.sent.length, 1);
  assert.equal(ok.calls.sent[0].signature, 'claimLateIncoming(address,bytes)');
  assert.deepEqual(plain(ok.calls.sent[0].proof), [1, 2, 3]);

  const changed = relay({ registered: OTHER_SET, stored: stored(signedClaim(REGISTERED).prepared) });
  const refused = await changed.invoke('/api/late-incoming/claim', { nullifier: NULLIFIER });
  assert.equal(refused.status, 409);
  assert.equal(refused.body.code, NOT_REGISTERED_MEMBER_SET);
  assert.equal(changed.calls.sent.length, 0);

  const closed = relay({ registered: OTHER_SET, stored: stored(closedClaim().prepared) });
  const closedSent = await closed.invoke('/api/late-incoming/claim', { nullifier: NULLIFIER });
  assert.equal(closedSent.body.recipientHead, 'closedHead');
  assert.equal(closed.calls.memberSetReads, 0);
  assert.equal(closed.calls.sent.length, 1);

  const used = relay({ nullifierUsed: true, stored: stored(signedClaim(REGISTERED).prepared) });
  assert.equal((await used.invoke('/api/late-incoming/claim', { nullifier: NULLIFIER })).body.alreadyClaimed, true);
  assert.equal(used.calls.sent.length, 0);
  const noStart = relay({ isStart: false, stored: stored(signedClaim(REGISTERED).prepared) });
  assert.equal((await noStart.invoke('/api/late-incoming/claim', { nullifier: NULLIFIER })).body.code, 'LATE_CLAIM_START_NOT_ATTESTED');
  assert.equal(noStart.calls.sent.length, 0);
  assert.equal((await relay().invoke('/api/late-incoming/claim', { nullifier: NULLIFIER })).status, 400);
});

test('the relay surfaces the two head-rule codes and the daemon client forwards the command', () => {
  const sendRouteError = slice('function sendRouteError(', '\n}\n') + '\n}\n';
  const ctx = { fullCliError: (e) => e.message, console: { error() {} } };
  vm.createContext(ctx); vm.runInContext(sendRouteError, ctx);
  for (const code of [NOT_CLOSED_HEAD, NOT_REGISTERED_MEMBER_SET]) {
    let answered;
    ctx.sendRouteError({ status() { return this; }, json(body) { answered = body; } }, Object.assign(new Error('refused'), { status: 409, code }));
    assert.equal(answered.code, code);
  }
  const blockProducer = fs.readFileSync(path.join(__dirname, '../../api/lib/block-producer.js'), 'utf8');
  assert.match(blockProducer, /function livePrepareLateIncoming\(channelId, body\) \{\s*return execute\(\{ command: 'livePrepareLateIncoming', channelId, \.\.\.body \}\);/);
  assert.match(blockProducer, /\n  livePrepareLateIncoming,\n/);
});

// ── node/common/wallet-join-identity.js: one Regev key, one slot ───────────────────────────────
test('a join that brings a Regev key which already has a slot is refused before the CLI runs', () => {
  const { assertJoinIdentity } = require('../common/wallet-join-identity');
  const key = (seed) => ({ a: [seed, seed + 1, seed + 2], b: [seed + 3, seed + 4, seed + 5] });
  const snapshot = {
    record: { channelId: 7, memberCount: 3 },
    members: [0, 1, 2, 3].map((slot) => ({ slot, pkG: `pk-${slot}`, regevPk: key(10 * slot) })),
    state: { balanceState: { recipients: ['0xa0', '0xa1', '0xa2', '0xd3'] } },
  };
  for (const deploying of [false, true]) {
    for (const slot of [0, 3]) {
      assert.throws(
        () => assertJoinIdentity(snapshot, { pkG: 'new-identity', recipient: '0xbad', regevPk: key(10 * slot) }, deploying),
        (e) => e.status === 409 && e.code === 'REGEV_KEY_ALREADY_JOINED' && e.message.includes(`slot ${slot}`),
      );
    }
  }
  // A fresh key joins; the registered identity re-joins with its own key (idempotent).
  assert.doesNotThrow(() => assertJoinIdentity(snapshot, { pkG: 'new-identity', recipient: '0xnew', regevPk: key(990) }, false));
  assert.doesNotThrow(() => assertJoinIdentity(snapshot, { pkG: 'pk-3', recipient: '0xd3', regevPk: key(30) }, true));
  // Snapshots or contributions without key material are not matched against each other.
  assert.doesNotThrow(() => assertJoinIdentity({ ...snapshot, members: snapshot.members.map(({ regevPk, ...m }) => m) }, { pkG: 'new-identity', recipient: '0xnew' }, false));
});

// ── api/routes/close.js: posted head awaiting finalization ───────────────────────────────────
function loadCloseRouter(cliImpl) {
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
  try { require(routerPath); } finally { Module._load = original; delete require.cache[routerPath]; }
  return async (route) => {
    const res = {
      statusCode: 200, body: null, headers: {},
      set(name, value) { this.headers[name] = value; return this; },
      status(code) { this.statusCode = code; return this; },
      json(payload) { this.body = payload; return this; },
    };
    handlers.get(route)({ params: { ch: '7' }, body: { manager: '0x2222222222222222222222222222222222222222' } }, res);
    for (let i = 0; i < 4; i += 1) await new Promise((resolve) => setImmediate(resolve));
    return res;
  };
}

test('close routes answer a posted head awaiting finalization with 409 + Retry-After, not a 500', async () => {
  const awaiting = Object.assign(new Error('Command failed: channel_member close'), {
    stderr: `error: [close] ${AWAITING_FINALIZATION}: the channel's newest signed sub-block (rollup block 41) carries head ${word('ab')}. The block is not finalized yet (latest finalized rollup block 39).`,
  });
  const invoke = loadCloseRouter(() => { throw awaiting; });
  for (const route of ['/request', '/submit-intent', '/challenge']) {
    const res = await invoke(route);
    assert.equal(res.statusCode, 409, route);
    assert.equal(res.body.code, AWAITING_FINALIZATION);
    assert.equal(res.body.postedBlock, 41);
    assert.equal(res.body.latestFinalizedBlock, 39);
    assert.equal(res.body.retryAfterSecs, 60);
    assert.equal(res.headers['Retry-After'], '60');
    assert.match(res.body.error, /not finalized yet/);
  }
  // A timing refusal keeps K1's shape and an ordinary failure stays a 500.
  const thawing = Object.assign(new Error('Command failed'), {
    stderr: 'close-timing-refusal: {"code":"ChannelThawing","retryAt":2000,"observedAt":1000,"waitSecs":1000}\nerror: requestClose not sent\n',
  });
  const timed = await loadCloseRouter(() => { throw thawing; })('/request');
  assert.equal(timed.statusCode, 409);
  assert.equal(timed.body.code, 'ChannelThawing');
  assert.equal(timed.headers['Retry-After'], '1000');
  const failed = await loadCloseRouter(() => { throw new Error('manager unavailable'); })('/request');
  assert.equal(failed.statusCode, 500);
  assert.equal(failed.headers['Retry-After'], undefined);
});

// ── hunt-3 J1-06: an unauthenticated repeat must not send the same L1 transaction again ─────────
test('J1-06: a late-incoming claim sent minutes ago is not sent again, reverted or not; an old send is', async () => {
  const stored = (claim) => ({ channel: 7, manager: '0xmanager', materializer: '0xmaterializer', prepared: signedClaim(REGISTERED).prepared, ...(claim ? { claim } : {}) });
  // First request sends and records when; the repeat (the "already claimed" read is at the
  // finalized block and still says no) is refused without sending.
  const r = relay({ stored: stored() });
  assert.equal((await r.invoke('/api/late-incoming/claim', { nullifier: NULLIFIER })).status, 200);
  assert.equal(typeof JSON.parse(r.files.get(`ch7/late_incoming_${NULLIFIER}.json`)).claim.sentAt, 'number');
  for (let i = 0; i < 3; i++) {
    const again = await r.invoke('/api/late-incoming/claim', { nullifier: NULLIFIER });
    assert.deepEqual([again.status, again.body.code], [409, 'LATE_CALL_RECENTLY_SENT']);
    assert.match(again.body.error, /transaction 0xtx.*Nothing was sent/);
  }
  assert.equal(r.calls.sent.length, 1);
  // A send older than the window does not hold the next attempt.
  // K4-07: a reverted send cost gas too and is throttled like any other.
  const reverted = relay({ stored: stored({ txHash: '0xold', status: '0x0', sentAt: Date.now() - 1000 }) });
  assert.equal((await reverted.invoke('/api/late-incoming/claim', { nullifier: NULLIFIER })).status, 409);
  const old = relay({ stored: stored({ txHash: '0xold', status: '0x1', sentAt: Date.now() - 16 * 60 * 1000 }) });
  assert.equal((await old.invoke('/api/late-incoming/claim', { nullifier: NULLIFIER })).status, 200);
  const fresh = relay({ stored: stored({ txHash: '0xold', status: '0x1', sentAt: Date.now() - 14 * 60 * 1000 }) });
  assert.equal((await fresh.invoke('/api/late-incoming/claim', { nullifier: NULLIFIER })).status, 409);
  assert.deepEqual([reverted.calls.sent.length, old.calls.sent.length, fresh.calls.sent.length], [0, 1, 0]);
});

test('K4-07: relay-paid late sends are capped per hour, whatever number of claims a caller prepared', async () => {
  const before = process.env.INTMAX_LATE_SENDS_PER_HOUR;
  process.env.INTMAX_LATE_SENDS_PER_HOUR = '3';
  try {
    const stored = { channel: 7, manager: '0xmanager', materializer: '0xmaterializer', prepared: signedClaim(REGISTERED).prepared };
    const r = relay({ stored });
    const statuses = [];
    for (let i = 0; i < 5; i++) {
      // Each round stands for another prepared claim: the per-claim window does not apply.
      r.files.set(`ch7/late_incoming_${NULLIFIER}.json`, JSON.stringify(stored));
      const out = await r.invoke('/api/late-incoming/claim', { nullifier: NULLIFIER });
      statuses.push(out.body.code || out.status);
    }
    assert.deepEqual(statuses, [200, 200, 200, 'LATE_CALL_BUDGET', 'LATE_CALL_BUDGET']);
    assert.equal(r.calls.sent.length, 3);
  } finally {
    if (before === undefined) delete process.env.INTMAX_LATE_SENDS_PER_HOUR; else process.env.INTMAX_LATE_SENDS_PER_HOUR = before;
  }
});

test('J1-06: the late-deposit claim and the start attestation use the same guard', async () => {
  const depositRoutes = slice('const LATE_RESEND_MS', '// ─── Late incoming: post-close claim');
  const files = new Map(), sent = [], handlers = new Map();
  let proofs = 0;
  const deposit = { depositNullifier: NULLIFIER, previousBalanceCommitment: START, depositor: '0xdep' };
  files.set(`ch7/late_deposit_${NULLIFIER}.json`, JSON.stringify({ manager: '0xmanager', materializer: '0xmaterializer', prepared: { statement: deposit, compactProof: [9] } }));
  const ctx = {
    app: { post: (url, handler) => handlers.set(url, handler) }, reqChannel: () => 7, process, console: { error() {}, log() {} },
    sendRouteError: (res, e) => res.status(e.status || 500).json({ error: e.message, ...(e.code ? { code: e.code } : {}) }),
    lateClaimContext: () => ({ manager: '0xmanager', materializer: '0xmaterializer', nullifierUsed: () => false, isLateClaimStart: () => true, finalizedSettledTxChain: word('7c'), finalizedTokenFundsDigest: word('7d') }),
    lateClaimStart: async () => ({ starts: [{ commitment: START }], start: null }),
    withLock: (_ch, fn) => Promise.resolve().then(fn), wc: (ch, name) => `ch${ch}/${name}`,
    fs: { readFileSync: (file) => { if (!files.has(file)) throw new Error(`ENOENT ${file}`); return files.get(file); }, existsSync: (file) => files.has(file) },
    producer: { liveLateClaimStartBacking: async () => { proofs += 1; return { compactProof: [7], commitment: START, source: 'own' }; } },
    writePrivateJsonAtomic: (file, value) => files.set(file, JSON.stringify(value)),
    sendMaterializerProofCall: (_materializer, _manager, signature) => { sent.push(signature); return { txHash: '0xtx', status: '0x1' }; },
  };
  vm.createContext(ctx);
  vm.runInContext(depositRoutes, ctx);
  const invoke = (url, body) => new Promise((resolve) => {
    let status = 200;
    handlers.get(url)({ body, query: { channel: '7' } }, { status(code) { status = code; return this; }, json(payload) { resolve({ status, body: JSON.parse(JSON.stringify(payload)) }); } });
  });
  assert.equal((await invoke('/api/late-deposit/claim', { nullifier: NULLIFIER })).status, 200);
  assert.equal((await invoke('/api/late-deposit/claim', { nullifier: NULLIFIER })).body.code, 'LATE_CALL_RECENTLY_SENT');
  assert.equal((await invoke('/api/late-claim/attest-start', {})).status, 200);
  const again = await invoke('/api/late-claim/attest-start', {});
  assert.deepEqual([again.status, again.body.code], [409, 'LATE_CALL_RECENTLY_SENT']);
  assert.deepEqual(sent, ['claimLateDeposit(address,bytes)', 'attestSignedHeadBacking(address,bytes)']);
  assert.equal(proofs, 1, 'the repeat is refused before the backing proof is built again');
});
