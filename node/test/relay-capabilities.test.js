'use strict';
// On a public chain the relay must refuse, before taking any lock or signing anything:
//  * a burn (partial withdrawal Step 1): its L1 settlement is not wired for a public chain, and a
//    burn without settlement stranded a user's 0.005 ETH on the v3 testnet;
//  * close / settle / withdraw / settlement deploy: the relay signs them with every co-signer key,
//    so a browser request would close the SHARED channel for everyone;
//  * a deposit target, unless the rollup is verified to finalize the producer's blocks: the first
//    Sepolia rollup could not, had no refund path, and locked every deposit for good.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-relay.js'), 'utf8');
const slice = (from, to) => source.slice(source.indexOf(from), source.indexOf(to, source.indexOf(from)));
const helpers = slice('let settlementReadiness', 'fs.mkdirSync(WORK');
const ROUTES = {
  '/api/cosign-burn': slice("app.post('/api/cosign-burn'", '// POST /api/deploy-settlement'),
  '/api/deploy-settlement': slice("app.post('/api/deploy-settlement'", '\n});\n') + '\n});\n',
  '/api/close': slice("app.post('/api/close'", '// POST /api/settle'),
  '/api/settle': slice("app.post('/api/settle'", '// POST /api/withdraw'),
  '/api/withdraw': slice("app.post('/api/withdraw'", '// Retired:'),
};

function call(route, devnet) {
  const handlers = {}, touched = [];
  const ctx = {
    isDevnet: () => devnet, relayChainId: () => (devnet ? 31337 : 11155111),
    app: { post: (p, h) => { handlers[p] = h; } }, CHANNELS: [7], validityDeployment: {}, setTimeout, process,
    findActiveTicket: () => null, pwSettlement: { start() {} },
    reqChannel: () => { touched.push('reqChannel'); return 7; },
    withLock: () => { touched.push('withLock'); return Promise.resolve(); },
    burnOperations: { run: () => { touched.push('burn'); } },
    sendRouteError() {}, console: { error() {} },
  };
  vm.createContext(ctx);
  vm.runInContext(helpers + ROUTES[route], ctx);
  let status = 200, body = null;
  handlers[route]({ body: {} }, { status(n) { status = n; return this; }, json(b) { body = b; } });
  return { status, body, touched };
}

for (const route of Object.keys(ROUTES)) {
  test(`${route} is refused on a public chain before any lock or signature`, () => {
    const r = call(route, false);
    assert.equal(r.status, 501);
    assert.equal(r.body.code, 'NOT_AVAILABLE');
    assert.deepEqual(r.touched, []);
  });
  test(`${route} still runs on the local devnet`, () => {
    const r = call(route, true);
    assert.ok(r.touched.includes('withLock'));
  });
}

// ── deposits: offered only into a rollup verified to finalize the producer's blocks ─────────────
const depositRoutes = slice('function deploymentOf(ch)', '// POST /api/l1-deposit');
const health = slice("app.get('/api/health'", '// GET /api/deployment');
const ROLLUP = '0x' + '3c'.repeat(20), RECIPIENT = '0x' + '07'.repeat(32);

function relay({ devnet = false, readiness, replicated = true } = {}) {
  const handlers = {}, touched = [], logged = [], retries = [];
  const ctx = {
    isDevnet: () => devnet, relayChainId: () => (devnet ? 31337 : 11155111), CHANNELS: [7, 8], process,
    app: { get: (p, h) => { handlers[p] = h; }, post() {} },
    reqChannel: () => { touched.push('reqChannel'); return 7; },
    wc: (_ch, name) => name, RPC: 'https://rpc.example', minConfirmationsForDisplay: () => 12,
    fs: { readFileSync: () => { touched.push('read'); return JSON.stringify({ rollup: ROLLUP, deposit_recipient: RECIPIENT }); } },
    validityDeployment: {
      servedRollup: () => ROLLUP,
      readiness: (rollup) => { touched.push('readiness:' + rollup); return readiness(); },
    },
    setTimeout: (fn, ms) => { retries.push(ms); return { unref() {} }; },
    console: { log: (m) => logged.push(m), error: (m) => logged.push(m) },
    // The deposit target is served only once a cluster peer holds the private base state
    // (live-replica.js, cluster-held state, bdf2ef4d).
    liveReplica: { ensureReplicated: async (_ch, why) => { touched.push('replica:' + why); return replicated; } },
  };
  vm.createContext(ctx);
  vm.runInContext(helpers + health + depositRoutes, ctx);
  // Refusals answer synchronously; a served deposit target awaits the replica check, so its
  // callers use getAsync.
  const get = (route) => {
    let status = 200, body = null;
    handlers[route]({ query: { channel: '7' } }, { status(n) { status = n; return this; }, json(b) { body = b; } });
    return { status, body };
  };
  const getAsync = async (route) => {
    let status = 200, body = null;
    await handlers[route]({ query: { channel: '7' } }, { status(n) { status = n; return this; }, json(b) { body = b; } });
    return { status, body };
  };
  return { ctx, get, getAsync, touched, logged, retries };
}

test('before the startup check, a public-chain relay offers no deposit target and touches nothing', () => {
  const r = relay({ readiness: () => assert.fail('not checked yet') });
  const info = r.get('/api/deposit-info');
  assert.equal(info.status, 501);
  assert.equal(info.body.code, 'NOT_AVAILABLE');
  assert.equal(info.body.capability, 'deposit');
  assert.match(info.body.error, /still checking/);
  assert.deepEqual(r.touched, []);
  const h = r.get('/api/health').body;
  assert.equal(h.capabilities.deposit, false);
  assert.match(h.unavailable.deposit, /still checking/);
});

test('an unverified or mismatched rollup keeps deposits off, with the reason, and is not retried', () => {
  const reason = "rollup cannot finalize this producer's blocks";
  const r = relay({ readiness: () => ({ ok: false, reason }) });
  r.ctx.checkSettlementReadiness();
  const info = r.get('/api/deposit-info');
  assert.equal(info.status, 501);
  assert.ok(info.body.error.includes(reason));
  assert.equal(r.get('/api/health').body.unavailable.deposit, reason);
  assert.deepEqual(r.retries, [], 'an operator must act; polling would not change the record');
  assert.ok(r.logged.some(m => /deposits and withdrawals disabled/.test(m)));
});

test('a transient chain-read failure keeps deposits off and re-checks a minute later', () => {
  const r = relay({ readiness: () => ({ ok: false, reason: 'could not read', transient: true }) });
  r.ctx.checkSettlementReadiness();
  assert.equal(r.get('/api/deposit-info').status, 501);
  assert.deepEqual(r.retries, [60 * 1000]);
});

test('a verified rollup serves the deposit target, and withdrawals once its validity prover is configured', async () => {
  const r = relay({ readiness: () => ({ ok: true, record: { rollup: ROLLUP } }) });
  let configured = null;
  r.ctx.checkSettlementReadiness((rollup) => { configured = rollup; });
  assert.equal(configured, ROLLUP, 'the validity prover is configured for the verified rollup');
  const info = await r.getAsync('/api/deposit-info');
  assert.ok(r.touched.includes('replica:deposit-info'), 'a peer holds the deposit salt before anyone deposits to it');
  assert.equal(info.status, 200);
  assert.deepEqual(JSON.parse(JSON.stringify(info.body)),
    { rollup: ROLLUP, chainId: 11155111, minConfirmations: 12, depositRecipient: RECIPIENT });
  let h = r.get('/api/health').body;
  assert.equal(h.capabilities.deposit, true);
  assert.equal(h.capabilities.partialWithdrawal, false, 'not before the validity prover is configured');
  assert.equal(h.capabilities.settlement, 'background');
  assert.match(h.unavailable.partialWithdrawal, /restart the relay/);
  vm.runInContext('validityConfigured = true', r.ctx);
  h = r.get('/api/health').body;
  assert.equal(h.capabilities.partialWithdrawal, false, 'not before the operator is known to fund settlement');
  assert.match(h.unavailable.partialWithdrawal, /operator's funds/);
  vm.runInContext("settlementFunding = { ok: false, reason: 'the operator cannot fund the L1 settlement of a withdrawal now: it needs 4.2 ETH' }", r.ctx);
  assert.match(r.get('/api/health').body.unavailable.partialWithdrawal, /needs 4.2 ETH/);
  vm.runInContext('settlementFunding = { ok: true }', r.ctx);
  h = r.get('/api/health').body;
  assert.equal(h.capabilities.partialWithdrawal, true);
  assert.equal(h.capabilities.deposit, true, 'deposits never depend on the operator funds');
  assert.deepEqual(JSON.parse(JSON.stringify(h.unavailable)), {});
});

test('a verified rollup withholds the deposit target until a cluster peer holds the private base state', async () => {
  const r = relay({ readiness: () => ({ ok: true, record: { rollup: ROLLUP } }), replicated: false });
  r.ctx.checkSettlementReadiness(() => {});
  const info = await r.getAsync('/api/deposit-info');
  assert.equal(info.status, 503);
  assert.match(info.body.error, /no cluster peer holds the private base state/);
  assert.equal(info.body.depositRecipient, undefined, 'no deposit target is handed out');
});

test('the deployment (chain and rollup) is served whatever the deposit capability, without a deposit target', () => {
  const r = relay({ readiness: () => ({ ok: false, reason: 'unverified' }) });
  r.ctx.checkSettlementReadiness();
  const d = r.get('/api/deployment');
  assert.equal(d.status, 200);
  // H5-11: off the devnet the relay's own RPC URL (possibly keyed) is never published.
  assert.deepEqual(JSON.parse(JSON.stringify(d.body)), { rollup: ROLLUP, chainId: 11155111, minConfirmations: 12 });
  assert.equal(JSON.stringify(d.body).includes('rpc.example'), false);
});

test('H5-11: the published RPC is PUBLIC_RPC when the operator names one; the devnet serves its local one', async () => {
  const named = relay({ readiness: () => ({ ok: true, record: { rollup: ROLLUP } }) });
  named.ctx.process = { env: { PUBLIC_RPC: 'https://public.example' } };
  named.ctx.checkSettlementReadiness(() => {});
  assert.equal(named.get('/api/deployment').body.rpc, 'https://public.example');
  assert.equal((await named.getAsync('/api/deposit-info')).body.rpc, 'https://public.example');
  const devnet = relay({ devnet: true, readiness: () => assert.fail('devnet is not checked') });
  assert.equal(devnet.get('/api/deployment').body.rpc, 'https://rpc.example');
});

test('the local devnet offers deposits without a validity deployment record', async () => {
  const r = relay({ devnet: true, readiness: () => assert.fail('devnet is not checked') });
  assert.equal((await r.getAsync('/api/deposit-info')).status, 200);
  const h = r.get('/api/health').body;
  assert.equal(h.capabilities.deposit, true);
  assert.equal(h.capabilities.partialWithdrawal, true);
  assert.equal(h.capabilities.settlement, 'interactive');
});

// ── withdrawals: offered only while the operator can fund their L1 settlement ──────────────────
// The rollup's views as `cast call` prints them: one value per line, large ones annotated.
function bondViews({ base, perPost, onL1, bond, balance }) {
  return (_bin, args) => {
    if (args[0] === 'balance') return `${balance()}\n`;
    switch (args[2]) {
      case 'baseStake()(uint256)': return `${base} [1e17]\n`;
      case 'postStake()(uint256)': return `${perPost} [1e15]\n`;
      case 'blockNumber()(uint64)': return `${onL1}\n`;
      case 'bonds(address)(uint96,uint48,uint48)': assert.equal(args[3], '0xoperator'); return bond().map(String).join('\n') + '\n';
      default: throw new Error('unexpected cast ' + args.join(' '));
    }
  };
}

test('the operator must be able to top its posting bond up for every block not yet on L1 plus the burn, and hold a gas reserve', async () => {
  const r = relay({ readiness: () => ({ ok: true, record: { rollup: ROLLUP } }) });
  r.ctx.checkSettlementReadiness(() => {});
  vm.runInContext('validityConfigured = true', r.ctx);
  const ether = 10n ** 18n;
  let balance = 25n * ether / 100n, bond = [0n, 0n, 0n];
  r.ctx.producer = { status: async () => ({ blockNumber: 4 }) };
  r.ctx.require = () => ({ l1SignerAddress: () => '0xoperator',
    sh: bondViews({ base: ether / 10n, perPost: ether / 1000n, onL1: 1, bond: () => bond, balance: () => balance }) });
  // Blocks 2..4 are not on L1, plus the burn's own: 4 posts. An empty bond needs the 0.1 ETH base
  // plus 4 x 0.001 ETH, and the settlement 0.2 ETH of gas: 0.304 ETH, more than the 0.25 held.
  const short = await r.ctx.checkSettlementFunding();
  assert.equal(short.ok, false);
  assert.match(short.reason, /needs 0\.304 ETH \(0\.104 ETH more posting bond for 4 block posts — a 0\.1 ETH base plus 0\.001 ETH per unfinalized post.*\) and has 0\.25 ETH/);
  assert.equal(r.get('/api/health').body.capabilities.partialWithdrawal, false);
  // A bond that already holds the base and one posted, unfinalized post needs 5 x 0.001 more: 0.004.
  bond = [ether / 10n + ether / 1000n, 3n, 2n];
  assert.equal((await r.ctx.checkSettlementFunding()).ok, true);
  assert.equal(r.get('/api/health').body.capabilities.partialWithdrawal, true);
  balance = 2n * ether / 10n;
  assert.match((await r.ctx.checkSettlementFunding()).reason, /needs 0\.204 ETH \(0\.004 ETH more posting bond/);
});

test('a rollup whose bond cannot be read offers no withdrawal', async () => {
  const r = relay({ readiness: () => ({ ok: true, record: { rollup: ROLLUP } }) });
  r.ctx.checkSettlementReadiness(() => {});
  vm.runInContext('validityConfigured = true', r.ctx);
  r.ctx.producer = { status: async () => ({ blockNumber: 4 }) };
  r.ctx.require = () => ({ l1SignerAddress: () => '0xoperator',
    sh: () => { throw Object.assign(new Error('execution reverted'), { stderr: 'execution reverted' }); } });
  const result = await r.ctx.checkSettlementFunding();
  assert.equal(result.ok, false);
  assert.match(result.reason, /could not check the operator's funds/);
  assert.equal(r.get('/api/health').body.capabilities.partialWithdrawal, false);
});

// FIX_SOL item 2: off chain 31337 the rollup refuses every deposit (DepositsNotOpen) until the
// first settlement manager is registered. The relay's own depositing `setup-backing` is its
// devnet bootstrap only: on a public chain it provisions nothing and says which order works.
test('a public-chain relay never runs setup-backing itself; it names the empty-genesis order', async () => {
  const body = slice('async function bootstrapBacking() {', '\nconst http = require');
  const ran = [];
  const ctx = {
    isDevnet: () => false, relayChainId: () => 11155111, needBacking: [7, 8], CHANNELS: [7, 8], console: { log() {}, error() {} },
    cli: (...args) => { ran.push(args); }, ensureAnvil: () => ran.push('anvil'), deployRollup: () => ran.push('deploy'),
    checkSettlementReadiness: () => ran.push('readiness'), require: () => assert.fail('nothing is loaded'),
  };
  vm.createContext(ctx);
  vm.runInContext(body, ctx);
  await assert.rejects(ctx.bootstrapBacking(), /SETUP_BACKING_EMPTY_GENESIS=1 channel_member setup-backing[\s\S]*DepositsNotOpen[\s\S]*bootstrap-real-chain\.js/);
  assert.deepEqual(ran, []);
  // Provisioned channels: only the readiness check, still no setup-backing.
  ctx.needBacking = [];
  await ctx.bootstrapBacking();
  assert.deepEqual(ran, ['readiness']);
});
