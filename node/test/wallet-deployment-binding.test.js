'use strict';
// hunt-3 H1-C3: a wasm wallet session that was not told its deployment pins the deployment of the
// first head it imports. Every shipped JS caller therefore binds the session (L1 chain id +
// IntmaxRollup) BEFORE the first import: the page from the deployment the relay reports, the node
// wrapper from its caller's configuration. The Rust side that refuses an unbound session is
// outside this test.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), vm = require('node:vm');
const ROLLUP = '0x' + '3c'.repeat(20);

// ── the page ────────────────────────────────────────────────────────────────────────────────────
const html = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-live.html'), 'utf8');
function page({ refuse = null, deployment = { chainId: 11155111, rollup: ROLLUP } } = {}) {
  const start = html.indexOf('async function bindSessionDeployment()'), end = html.indexOf('worker.onmessage', start);
  assert.ok(start > 0 && end > start);
  const posted = [];
  const ctx = {
    _callId: 0, handlers: {}, posted,
    fetchDeploymentInfo: async () => { posted.push({ action: 'GET /api/deployment' }); if (!deployment) throw new Error('relay down'); return deployment; },
    noteVerifiedHead: async () => {},
    worker: { postMessage: (message) => {
      posted.push(message);
      const h = ctx.handlers[message._callId];
      setImmediate(() => (refuse && refuse(message) ? h.reject(new Error(refuse(message))) : h.resolve('{}')));
    } },
  };
  vm.createContext(ctx);
  vm.runInContext(html.slice(start, end), ctx);
  return ctx;
}

test('the page binds the session to the relay-reported deployment before every view import', async () => {
  const ctx = page();
  await ctx.call('keygenSeeded', { seed: 's' });
  await ctx.call('importView', { viewJson: '{}' });
  await ctx.call('importView', { viewJson: '{}' });
  const seen = ctx.posted.map((m) => m.action);
  assert.deepEqual(seen, ['keygenSeeded', 'GET /api/deployment', 'setDeployment', 'importView', 'GET /api/deployment', 'setDeployment', 'importView']);
  const bind = ctx.posted[2];
  assert.deepEqual([bind.chainId, bind.rollup], [11155111, ROLLUP]);
});

test('the page imports nothing when the session cannot be bound', async () => {
  // The wasm refuses (another deployment, or an old pkg/ without the export).
  let ctx = page({ refuse: (m) => (m.action === 'setDeployment' ? 'SECURITY: this session works on deployment 0x01; refusing to switch' : null) });
  await assert.rejects(ctx.call('importView', { viewJson: '{}' }), /refusing to switch/);
  assert.equal(ctx.posted.some((m) => m.action === 'importView'), false);
  // The relay does not report a deployment.
  ctx = page({ deployment: null });
  await assert.rejects(ctx.call('importView', { viewJson: '{}' }), /relay down/);
  assert.equal(ctx.posted.some((m) => m.action === 'importView' || m.action === 'setDeployment'), false);
});

test('every view import of the page goes through call()', () => {
  // `wallet_import_view` is reached only by the worker action `importView`, posted only by call().
  assert.equal(html.split("action: 'importView'").length - 1, 0);
  const direct = html.split('\n').filter((line) => /postMessage\(/.test(line) && !/_callId: id/.test(line) && !/action:\s*'init'/.test(line));
  assert.deepEqual(direct, [], 'no other worker.postMessage carries a wallet action');
});

// ── the worker ──────────────────────────────────────────────────────────────────────────────────
test('the worker names a wasm package that predates the binding instead of importing unbound', () => {
  const worker = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-worker.js'), 'utf8');
  const start = worker.indexOf('setDeployment: (a) => {'), end = worker.indexOf('signState:', start);
  assert.ok(start > 0 && end > start);
  const build = (wasm) => { const ctx = { wasm }; vm.createContext(ctx); return vm.runInContext(`({ ${worker.slice(start, end)} })`, ctx).setDeployment; };
  assert.throws(() => build({})({ chainId: 1, rollup: ROLLUP }), /wallet_set_deployment is missing\); rebuild and redeploy the wasm package/);
  const calls = [];
  assert.equal(build({ wallet_set_deployment: (...a) => { calls.push(a); return '0xd1'; } })({ chainId: 11155111, rollup: ROLLUP }), '0xd1');
  assert.deepEqual(calls, [['11155111', ROLLUP]]);
});

// ── node/common/wallet.js ───────────────────────────────────────────────────────────────────────
function nodeWallet(t, { withExport = true } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wallet-binding-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, 'intmax3_zkp.js'), `
    const calls = []; exports.calls = calls;
    exports.wallet_keygen_seeded = (seed) => { calls.push(['keygen', seed]); return '{"pkG":"0x01"}'; };
    ${withExport ? "exports.wallet_set_deployment = (chainId, rollup) => { calls.push(['setDeployment', chainId, rollup]); return '0xd1'; };" : ''}
    exports.wallet_import_view = () => { calls.push(['importView']); return '{"slot":3}'; };
    exports.wallet_import_channel = () => { calls.push(['importChannel']); return '{}'; };
  `);
  const { Wallet } = require('../common/wallet');
  const wallet = new Wallet({ pkgDir: dir });
  return { wallet, calls: require(path.join(dir, 'intmax3_zkp.js')).calls };
}

test('the node wallet refuses to import a head before it was told its deployment', (t) => {
  const { wallet, calls } = nodeWallet(t);
  wallet.keygen('aa');
  assert.throws(() => wallet.importView({}), /call wallet\.setDeployment\(\{ chainId, rollup \}\) before importing/);
  assert.throws(() => wallet.importChannel({}), /call wallet\.setDeployment/);
  assert.deepEqual(calls, [['keygen', 'aa']]);
  for (const bad of [{}, { chainId: 0, rollup: ROLLUP }, { chainId: 1, rollup: '0x12' }, { chainId: '1x', rollup: ROLLUP }, undefined]) {
    assert.throws(() => wallet.setDeployment(bad), /setDeployment needs/);
  }
});

test('the node wallet binds every session it creates, before the import', (t) => {
  const { wallet, calls } = nodeWallet(t);
  // Configured once, before any key exists (the e2e scripts) …
  wallet.setDeployment({ chainId: 31338, rollup: ROLLUP });
  assert.deepEqual(calls, []);
  wallet.keygen('aa');
  wallet.importView({});
  wallet.keygen('bb'); // a new key is a new wasm session: bound again
  wallet.importChannel({});
  assert.deepEqual(calls, [
    ['keygen', 'aa'], ['setDeployment', '31338', ROLLUP], ['setDeployment', '31338', ROLLUP], ['importView'],
    ['keygen', 'bb'], ['setDeployment', '31338', ROLLUP], ['setDeployment', '31338', ROLLUP], ['importChannel'],
  ]);
  // … or right after the key (the delegate daemon): bound at once.
  const second = nodeWallet(t);
  second.wallet.keygen('cc');
  second.wallet.setDeployment({ chainId: 1, rollup: ROLLUP });
  assert.deepEqual(second.calls, [['keygen', 'cc'], ['setDeployment', '1', ROLLUP]]);
});

test('the node wallet names a WASM build without the binding', (t) => {
  const { wallet, calls } = nodeWallet(t, { withExport: false });
  wallet.setDeployment({ chainId: 1, rollup: ROLLUP });
  assert.throws(() => wallet.keygen('aa'), /wallet_set_deployment is missing\); rebuild it with hosting\/build-wallet-node-wasm\.sh/);
  assert.throws(() => wallet.importView({}), /wallet_set_deployment is missing/);
  assert.equal(calls.some((c) => c[0] === 'importView'), false);
});

test('every shipped caller of the node wallet configures its deployment', () => {
  for (const file of ['node/delegate/index.js', 'hosting/wallet/wallet-l1-e2e.js', 'hosting/wallet/test/wallet-public-chain-e2e.js', 'hosting/wallet/test/wallet-tail-e2e.js']) {
    const text = fs.readFileSync(path.join(__dirname, '../..', file), 'utf8');
    assert.match(text, /wallet\.setDeployment\(\{/, file);
  }
});
