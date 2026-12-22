'use strict';
// A delegate wallet adopts a head that credits its slot only with the proofs the co-signers
// verified for those credits (Immunefi #108166: a replayed earlier ciphertext must not be
// decrypted and published by a claim). This file covers the JS half: the relay serves the records
// a co-signer host retained, the page and the Node wrapper fetch what the wasm asks for and hand
// it over with the view. The verification itself is Rust (src/slot_view.rs).
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), vm = require('node:vm');
const creditEvidence = require('../../hosting/wallet/credit-evidence');
const { Wallet } = require('../common/wallet');

const digest = (byte) => '0x' + byte.repeat(32);

function store(records) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'credit-evidence-'));
  fs.mkdirSync(path.join(dir, creditEvidence.DIRECTORY));
  for (const r of records) {
    fs.writeFileSync(
      path.join(dir, creditEvidence.DIRECTORY, `${r.slot}_${r.tokenSlot}_${r.cellAfter.slice(2)}.json`),
      JSON.stringify(r),
    );
  }
  return dir;
}
// Slot 3, token 0: base aa -> bb -> cc -> dd (three credits); token 1: base aa -> ee.
const chain = [
  { slot: 3, tokenSlot: 0, ordinal: 1, cellBefore: digest('aa'), cellAfter: digest('bb'), evidence: { kind: 'l1Deposit' } },
  { slot: 3, tokenSlot: 0, ordinal: 2, cellBefore: digest('bb'), cellAfter: digest('cc'), evidence: { kind: 'inChannel' } },
  { slot: 3, tokenSlot: 0, ordinal: 3, cellBefore: digest('cc'), cellAfter: digest('dd'), evidence: { kind: 'interChannel' } },
  { slot: 3, tokenSlot: 1, ordinal: 1, cellBefore: digest('aa'), cellAfter: digest('ee'), evidence: { kind: 'l1Deposit' } },
];

test('the relay serves the last credits of the cell the wallet was shown, newest first', () => {
  const dir = store(chain);
  const two = JSON.parse(creditEvidence.readCreditEvidence(dir, 3, `0:${digest('dd')}:2`));
  assert.deepEqual(two.map((r) => r.ordinal), [3, 2]);
  // A wallet that verified nothing yet asks for the whole history of the cell.
  const all = JSON.parse(creditEvidence.readCreditEvidence(dir, 3, `0:${digest('dd')}:3,1:${digest('ee')}:1`));
  assert.deepEqual(all.map((r) => [r.tokenSlot, r.ordinal]), [[0, 3], [0, 2], [0, 1], [1, 1]]);
  // An older view of the same cell is still served after later credits landed.
  const older = JSON.parse(creditEvidence.readCreditEvidence(dir, 3, `0:${digest('cc').toUpperCase().replace('0X', '0x')}:1`));
  assert.deepEqual(older.map((r) => r.ordinal), [2]);
});

test('a record this host does not hold is a 404, never a shorter answer', () => {
  const dir = store(chain);
  // Past the base of the cell, an unknown cell, another slot's request.
  for (const [slot, need] of [[3, `0:${digest('dd')}:4`], [3, `0:${digest('99')}:1`], [4, `0:${digest('dd')}:1`]]) {
    assert.throws(() => creditEvidence.readCreditEvidence(dir, slot, need),
      (e) => e.status === 404 && e.code === 'CREDIT_EVIDENCE_NOT_HELD');
  }
  // A record filed under another cell than the one it names is not served.
  const forged = store([{ ...chain[0], cellAfter: digest('bb') }]);
  fs.renameSync(
    path.join(forged, creditEvidence.DIRECTORY, `3_0_${'bb'.repeat(32)}.json`),
    path.join(forged, creditEvidence.DIRECTORY, `3_0_${'cc'.repeat(32)}.json`),
  );
  assert.throws(() => creditEvidence.readCreditEvidence(forged, 3, `0:${digest('cc')}:1`), /not the record it is filed as/);
});

test('a malformed request is refused before any file is opened', () => {
  const dir = store(chain);
  for (const need of [undefined, '', '0', `0:${digest('dd')}`, `0:${digest('dd')}:0`, `0:${digest('dd')}:65`,
    `10:${digest('dd')}:1`, `0:0x1234:1`, `0:../../cli_state.json:1`, `0:${digest('dd')}:1,0:${digest('cc')}:1`]) {
    assert.throws(() => creditEvidence.readCreditEvidence(dir, 3, need), (e) => e.status === 400, String(need));
  }
  assert.throws(() => creditEvidence.readCreditEvidence(dir, -1, `0:${digest('dd')}:1`), (e) => e.status === 400);
  assert.deepEqual(creditEvidence.needQueries({ need: [{ tokenSlot: 0, cell: digest('DD').replace('DD', 'dd'), count: 2 }] }),
    [`0:${digest('dd')}:2`]);
});

test('the relay route serves the store of the requested channel', () => {
  const relay = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-relay.js'), 'utf8');
  const start = relay.indexOf("app.get('/api/credit-evidence'"), end = relay.indexOf("app.get('/api/member'", start);
  assert.ok(start > 0 && end > start);
  const route = relay.slice(start, end);
  assert.match(route, /const ch = reqChannel\(req\)/);
  assert.match(route, /creditEvidence\.readCreditEvidence\(chDir\(ch\), Number\(slotRaw\), req\.query\.need\)/);
  assert.match(route, /sendRouteError\(res, e\)/);
});

// ── the page ────────────────────────────────────────────────────────────────────────────────
const html = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-live.html'), 'utf8');
function page({ need = [], served = null } = {}) {
  const start = html.indexOf('async function withCreditEvidence('), end = html.indexOf('worker.onmessage', start);
  assert.ok(start > 0 && end > start);
  const posted = [], fetched = [];
  const ctx = {
    _callId: 0, handlers: {}, posted, fetched, JSON, Number, String, Array, Error,
    bindSessionDeployment: async () => {},
    noteVerifiedHead: async () => {},
    fetch: async (url) => {
      fetched.push(url);
      if (!served) return { ok: false, text: async () => JSON.stringify({ error: 'this host holds no credit evidence' }) };
      return { ok: true, text: async () => JSON.stringify(served(url)) };
    },
    worker: { postMessage: (message) => {
      posted.push(message);
      const h = ctx.handlers[message._callId];
      const result = message.action === 'creditEvidenceRequest' ? JSON.stringify({ channel: 7, slot: 3, need }) : '{}';
      setImmediate(() => h.resolve(result));
    } },
  };
  vm.createContext(ctx);
  vm.runInContext(html.slice(start, end), ctx);
  return ctx;
}

test('the page fetches the credits the wasm has not verified and hands them over with the view', async () => {
  const need = [{ tokenSlot: 0, cell: digest('dd'), count: 2 }, { tokenSlot: 1, cell: digest('ee'), count: 1 }];
  const ctx = page({ need, served: (url) => [{ from: url }] });
  for (const action of ['importView', 'finalize']) {
    ctx.posted.length = 0; ctx.fetched.length = 0;
    await ctx.call(action, { viewJson: '{"v":1}' });
    assert.deepEqual(ctx.posted.map((m) => m.action), ['creditEvidenceRequest', action]);
    assert.deepEqual(ctx.fetched, [
      `/api/credit-evidence?channel=7&slot=3&need=0:${digest('dd')}:2`,
      `/api/credit-evidence?channel=7&slot=3&need=1:${digest('ee')}:1`,
    ]);
    const sent = ctx.posted[1];
    assert.equal(sent.viewJson, '{"v":1}');
    assert.deepEqual(JSON.parse(sent.evidenceJson).map((r) => r.from), ctx.fetched);
  }
});

test('the page fetches nothing when the wasm needs nothing, and adopts nothing when the relay withholds', async () => {
  let ctx = page();
  await ctx.call('importView', { viewJson: '{}' });
  assert.deepEqual(ctx.fetched, []);
  assert.equal(ctx.posted[1].evidenceJson, undefined);
  // Withheld evidence: the view never reaches the wasm, so the session keeps its last head.
  ctx = page({ need: [{ tokenSlot: 0, cell: digest('dd'), count: 1 }] });
  await assert.rejects(ctx.call('finalize', { viewJson: '{}' }), /did not serve the proof of a credit/);
  assert.equal(ctx.posted.some((m) => m.action === 'finalize'), false);
});

// ── the worker ───────────────────────────────────────────────────────────────────────────────
test('the worker passes the evidence to both adopting exports and names an old wasm package', () => {
  const worker = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-worker.js'), 'utf8');
  assert.match(worker, /importView: \(a\) => wasm\.wallet_import_view\(a\.viewJson, a\.evidenceJson\)/);
  assert.match(worker, /finalize: \(a\) => wasm\.wallet_finalize\(a\.viewJson, a\.evidenceJson\)/);
  assert.match(worker, /wallet_credit_evidence_request is missing/);
  const rust = fs.readFileSync(path.join(__dirname, '../../src/wasm_wallet.rs'), 'utf8');
  for (const name of ['wallet_import_view', 'wallet_finalize']) {
    const at = rust.indexOf(`pub fn ${name}(`);
    assert.ok(at > 0);
    assert.match(rust.slice(at, rust.indexOf(')', at)), /evidence_json: Option<String>/, name);
  }
  assert.match(rust, /pub fn wallet_credit_evidence_request\(view_json: String\)/);
});

// ── the Node wrapper ─────────────────────────────────────────────────────────────────────────
function fakePkg(dir, withRequest = true) {
  fs.writeFileSync(path.join(dir, 'intmax3_zkp.js'), `
    const calls = [];
    module.exports = {
      calls,
      wallet_keygen_seeded: () => '{"pkG":"0x01"}',
      wallet_set_deployment: () => '0x00',
      wallet_verified_head: () => 'null',
      wallet_import_view: (view, evidence) => { calls.push(['importView', view, evidence]); return '{"slot":3}'; },
      wallet_finalize: (view, evidence) => { calls.push(['finalize', view, evidence]); return '{"slot":3}'; },
      ${withRequest ? `wallet_credit_evidence_request: (view) => { calls.push(['request', view]); return '{"channel":7,"slot":3,"need":[{"tokenSlot":0,"cell":"${digest('dd')}","count":1}]}'; },` : ''}
    };
  `);
}

test('the Node wrapper reports what to fetch and passes the records as JSON text', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'credit-evidence-wallet-'));
  fakePkg(dir);
  const wallet = new Wallet({ pkgDir: dir });
  wallet.keygen('ab'.repeat(32));
  wallet.setDeployment({ chainId: 31337, rollup: '0x' + '11'.repeat(20) });
  const request = wallet.creditEvidenceRequest({ v: 1 });
  assert.deepEqual(creditEvidence.needQueries(request), [`0:${digest('dd')}:1`]);
  const records = [{ ordinal: 1 }];
  wallet.importView({ v: 1 }, records);
  wallet.finalize('{"v":2}', JSON.stringify(records));
  wallet.importView({ v: 3 });
  const mod = require(path.join(dir, 'intmax3_zkp.js'));
  assert.deepEqual(mod.calls, [
    ['request', '{"v":1}'],
    ['importView', '{"v":1}', '[{"ordinal":1}]'],
    ['finalize', '{"v":2}', '[{"ordinal":1}]'],
    ['importView', '{"v":3}', undefined],
  ]);
  assert.throws(() => wallet.importView({}, { not: 'an array' }), /credit evidence must be an array/);
});

test('the Node wrapper names a wasm package that cannot verify credits', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'credit-evidence-old-'));
  fakePkg(dir, false);
  const wallet = new Wallet({ pkgDir: dir });
  wallet.keygen('cd'.repeat(32));
  assert.throws(() => wallet.creditEvidenceRequest({}), /wallet_credit_evidence_request is missing/);
});

// ── recovery: a wallet with no record of its slot (seed only), or with a stale one ────────────
// Slot 3, token 0, oldest to newest:
//   aa (opening cell) -credit-> bb -own send-> c1 -credit-> c2 -own burn-> d1 -own refresh-> e1
//   -credit-> e2 -credit-> e3 (the head's cell).
// The own send went to the delegate at slot 4: its record shares the evidence of slot 4's credit.
const history = [
  { slot: 3, tokenSlot: 0, ordinal: 1, cellBefore: digest('aa'), cellAfter: digest('bb'), evidence: { kind: 'l1Deposit' } },
  { slot: 4, tokenSlot: 0, ordinal: 1, cellBefore: digest('aa'), cellAfter: digest('f1'), evidence: { kind: 'inChannel', proof: 'shared' } },
  { slot: 3, tokenSlot: 0, ordinal: 0, cellBefore: digest('bb'), cellAfter: digest('c1'), evidenceOf: `4_0_${'f1'.repeat(32)}.json` },
  { slot: 3, tokenSlot: 0, ordinal: 1, cellBefore: digest('c1'), cellAfter: digest('c2'), evidence: { kind: 'inChannel' } },
  { slot: 3, tokenSlot: 0, ordinal: 0, cellBefore: digest('c2'), cellAfter: digest('d1'), evidence: { kind: 'interChannelDebit' } },
  { slot: 3, tokenSlot: 0, ordinal: 0, cellBefore: digest('d1'), cellAfter: digest('e1'), evidence: { kind: 'refresh' } },
  { slot: 3, tokenSlot: 0, ordinal: 1, cellBefore: digest('e1'), cellAfter: digest('e2'), evidence: { kind: 'l1Deposit' } },
  { slot: 3, tokenSlot: 0, ordinal: 2, cellBefore: digest('e2'), cellAfter: digest('e3'), evidence: { kind: 'inChannel' } },
];
const served = (dir, need) => JSON.parse(creditEvidence.readCreditEvidence(dir, 3, need)).map((r) => r.cellAfter.slice(2, 4));

test('a wallet with no record is served the credits of its cell and the own debit under them', () => {
  const dir = store(history);
  // Head e3: two credits, then the refresh (it names no token position, so the walk goes on)
  // and the burn, which is the base such a wallet accepts. Nothing older is read.
  assert.deepEqual(served(dir, `0:${digest('e3')}:2:-`), ['e3', 'e2', 'e1', 'd1']);
  // A cell with no credit on it (right after the own send): count 0, the debit record alone.
  assert.deepEqual(served(dir, `0:${digest('c1')}:0:-`), ['c1']);
  assert.deepEqual(served(dir, `0:${digest('c2')}:1:-`), ['c2', 'c1']);
  // A cell that starts at the opening cell: the credits, and nothing is held under them.
  assert.deepEqual(served(dir, `0:${digest('bb')}:1:-`), ['bb']);
  // The own send's record is served with the evidence of the credit record it names.
  const [debit] = JSON.parse(creditEvidence.readCreditEvidence(dir, 3, `0:${digest('c1')}:0:-`));
  assert.deepEqual(debit.evidence, { kind: 'inChannel', proof: 'shared' });
  assert.equal(debit.evidenceOf, undefined);
  assert.deepEqual([debit.slot, debit.ordinal, debit.cellBefore], [3, 0, digest('bb')]);
});

test('a wallet with a record is served the records from its recorded cell on, and no others', () => {
  const dir = store(history);
  // Current record (cell e2): the one new credit, exactly as before.
  assert.deepEqual(served(dir, `0:${digest('e3')}:1:${digest('e2')}`), ['e3']);
  assert.deepEqual(served(dir, `0:${digest('e3')}:1`), ['e3']);
  // A built ciphertext is outstanding (e1): the credits on it.
  assert.deepEqual(served(dir, `0:${digest('e3')}:2:${digest('d1')}.${digest('e1')}`), ['e3', 'e2']);
  // Stale record (cell bb; other sessions of the same seed made every change since): the whole
  // way back to it, through every own change.
  assert.deepEqual(served(dir, `0:${digest('e3')}:2:${digest('BB').toLowerCase()}`), ['e3', 'e2', 'e1', 'd1', 'c2', 'c1']);
  // A recorded cell the history does not pass through: served back to where the records end;
  // the wallet then refuses the head (its walk does not reach its recorded cell).
  assert.deepEqual(served(dir, `0:${digest('e3')}:2:${digest('99')}`), ['e3', 'e2', 'e1', 'd1', 'c2', 'c1', 'bb']);
});

test('a required record that is not held is a 404; a broken or oversized history is refused', () => {
  const dir = store(history);
  for (const need of [`0:${digest('bb')}:2:-`, `0:${digest('99')}:1:-`, `0:${digest('99')}:1:${digest('aa')}`]) {
    assert.throws(() => creditEvidence.readCreditEvidence(dir, 3, need),
      (e) => e.status === 404 && e.code === 'CREDIT_EVIDENCE_NOT_HELD', need);
  }
  // An unknown cell that needs no credit: nothing is held, nothing is served.
  assert.deepEqual(served(dir, `0:${digest('99')}:0:-`), []);
  // The record a shared-evidence record names is gone: not held.
  const gone = store(history.filter((r) => r.slot !== 4));
  assert.deepEqual(served(gone, `0:${digest('c2')}:1:-`), ['c2']);
  assert.throws(() => creditEvidence.readCreditEvidence(gone, 3, `0:${digest('c2')}:2:-`), (e) => e.status === 404);
  // A record must not name a file outside the store.
  const escaping = store([{ ...history[2], evidenceOf: '../cli_state.json' }]);
  assert.throws(() => creditEvidence.readCreditEvidence(escaping, 3, `0:${digest('c1')}:0:-`), /points outside the store/);
  // A history longer than one answer may carry is refused, not truncated.
  const long = [];
  const cellOf = (i) => '0x' + i.toString(16).padStart(64, '0');
  for (let i = 1; i <= creditEvidence.MAX_RECORDS_PER_NEED + 1; i++) {
    long.push({ slot: 3, tokenSlot: 0, ordinal: 0, cellBefore: cellOf(i - 1), cellAfter: cellOf(i), evidence: { kind: 'refresh' } });
  }
  assert.throws(() => creditEvidence.readCreditEvidence(store(long), 3, `0:${cellOf(long.length)}:0:${digest('99')}`),
    (e) => e.status === 400 && e.code === 'CREDIT_EVIDENCE_CHAIN_TOO_LONG');
  for (const need of [`0:${digest('e3')}:1:`, `0:${digest('e3')}:1:0x12`, `0:${digest('e3')}:1:-.-`, `0:${digest('e3')}:65:-`,
    `0:${digest('e3')}:1:${digest('aa')}.`, `0:${digest('e3')}:1:${digest('aa')}:-`]) {
    assert.throws(() => creditEvidence.readCreditEvidence(dir, 3, need), (e) => e.status === 400, need);
  }
});

test('page, harness and wrapper send the query the wasm states for each entry', async () => {
  const query = `0:${digest('e3')}:2:-`;
  assert.deepEqual(creditEvidence.needQueries({ need: [{ tokenSlot: 0, cell: digest('e3'), count: 2, from: [], query }] }), [query]);
  const ctx = page({ need: [{ tokenSlot: 0, cell: digest('e3'), count: 2, from: [], query }], served: (url) => [{ from: url }] });
  await ctx.call('importView', { viewJson: '{"v":1}' });
  assert.deepEqual(ctx.fetched, [`/api/credit-evidence?channel=7&slot=3&need=${query}`]);
  const harness = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/test/wallet-public-chain-e2e.js'), 'utf8');
  assert.match(harness, /const need = n\.query \|\| /);
  // The harness switches user with keygen and no stored record: every switch is a recovery
  // from the seed alone, and every adopting call goes through the evidence helper.
  assert.doesNotMatch(harness, /verifiedHeadPath/);
  assert.match(harness, /wallet\.importView\(view, await creditEvidence\(wallet, u\.ch, view\)\)/);
  const rust = fs.readFileSync(path.join(__dirname, '../../src/slot_view.rs'), 'utf8');
  assert.match(rust, /query: format!\("\{token_slot\}:\{\}:\{count\}:\{stops\}", cell\.to_hex\(\)\)/);
});
