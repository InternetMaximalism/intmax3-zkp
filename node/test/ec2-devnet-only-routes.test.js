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

function relay(chainId, env = {}) {
  const handlers = {}, touched = [];
  let reads = 0;
  const ctx = {
    RPC: 'http://rpc.invalid', console: { error() {}, log() {} }, process: { env },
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

// K4-12: "devnet" is not the RPC's word alone when the operator configured the chain.
test('an RPC that answers 31337 does not open the routes when L1_CHAIN_ID names another chain', () => {
  const lied = relay(31337, { L1_CHAIN_ID: '11155111' });
  assert.equal(lied.call('/api/close').status, 501);
  assert.deepEqual(lied.touched, []);
  const devnet = relay(31337, { L1_CHAIN_ID: '31337' });
  devnet.call('/api/close');
  assert.deepEqual(devnet.touched, ['reqChannel', 'withLock']);
});

test('api/lib/cli chainId refuses an RPC whose chain id differs from L1_CHAIN_ID', () => {
  const os = require('node:os');
  const { execFileSync } = require('node:child_process');
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'intmax-fake-cast-'));
  try {
    fs.writeFileSync(path.join(bin, 'cast'), '#!/bin/sh\necho 31337\n', { mode: 0o755 });
    const read = (pinned) => {
      const env = { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH}` };
      if (pinned === null) delete env.L1_CHAIN_ID; else env.L1_CHAIN_ID = pinned;
      const script = "const cli = require(process.argv[1]); try { console.log(cli.chainId()); } catch (e) { console.log('REFUSED ' + e.message); try { cli.chainId(); console.log('CACHED'); } catch (_) { console.log('STILL REFUSED'); } }";
      return execFileSync(process.execPath, ['-e', script, path.join(__dirname, '../../api/lib/cli.js')], { env, encoding: 'utf8' }).trim();
    };
    assert.equal(read(null), '31337');
    assert.equal(read('31337'), '31337');
    assert.match(read('11155111'), /^REFUSED the RPC .* answers chain 31337 but L1_CHAIN_ID is 11155111[^\n]*\nSTILL REFUSED$/);
  } finally { fs.rmSync(bin, { recursive: true, force: true }); }
});
