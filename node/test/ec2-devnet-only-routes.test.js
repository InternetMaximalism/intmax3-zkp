'use strict';
// hunt-3 J1-02: wallet-relay-ec2.js has no authentication. Its close / settle / withdraw /
// deploy-settlement / pw-finalize routes sign with every co-signer key of a shared channel and
// spend the host's L1 funds, so they answer 501 unless the RPC reports the local devnet (31337).
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-relay-ec2.js'), 'utf8');
const slice = (from, to) => {
  const start = source.indexOf(from), end = source.indexOf(to, start);
  assert.ok(start >= 0 && end > start, `relay source has ${from}`);
  return source.slice(start, end);
};
const gate = slice('let rpcIsDevnet = null;', 'function rollupOf(ch)');
const routes = slice("app.post('/api/deploy-settlement'", "app.get('/api/settlement'")
  + slice("app.post('/api/pw-finalize'", "app.post('/api/claim'");
const ROUTES = ['/api/deploy-settlement', '/api/pw-finalize', '/api/close', '/api/settle', '/api/withdraw'];

function relay(chainId) {
  const handlers = {}, touched = [];
  let reads = 0;
  const ctx = {
    RPC: 'http://rpc.invalid', console: { error() {}, log() {} },
    require: (name) => {
      assert.equal(name, 'child_process');
      return { execFileSync: (bin, args) => { reads += 1; assert.deepEqual([bin, args[0]], ['cast', 'chain-id']); if (chainId === null) throw new Error('rpc down'); return `${chainId}\n`; } };
    },
    app: { post: (route, h) => { handlers[route] = h; } },
    reqChannel: () => { touched.push('reqChannel'); return 7; },
    withLock: () => { touched.push('withLock'); return Promise.resolve(); },
  };
  vm.createContext(ctx);
  vm.runInContext(gate + routes, ctx);
  const call = (route) => {
    let status = 200, body = null;
    handlers[route]({ query: {}, body: { manager: '0x01' } }, { status(n) { status = n; return this; }, json(b) { body = b; } });
    return { status, body };
  };
  return { call, touched, reads: () => reads };
}

for (const route of ROUTES) {
  test(`${route} answers 501 on a public chain before any lock or signature`, () => {
    const r = relay(11155111);
    const out = r.call(route);
    assert.deepEqual([out.status, out.body.code], [501, 'DEVNET_ONLY']);
    assert.deepEqual(r.touched, []);
  });
  test(`${route} still runs on the local devnet`, () => {
    const r = relay(31337);
    r.call(route);
    assert.deepEqual(r.touched, ['reqChannel', 'withLock']);
  });
}

test('an unreadable RPC keeps the routes closed and is read again; a read chain id is cached', () => {
  const down = relay(null);
  assert.equal(down.call('/api/close').status, 501);
  assert.equal(down.call('/api/close').status, 501);
  assert.deepEqual([down.reads(), down.touched.length], [2, 0]);
  const up = relay(1);
  up.call('/api/close'); up.call('/api/settle');
  assert.equal(up.reads(), 1);
});
