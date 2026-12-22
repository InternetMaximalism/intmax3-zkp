'use strict';
// hunt-3 J1-03: the relay's cluster peer routes (/api/cluster/propose|signature|missing|halt) sit
// on the open listener. They are accepted only with an HMAC under INTMAX_CLUSTER_SECRET over the
// route, a timestamp and the JSON body; the sending side (`post`) adds exactly that.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm'), crypto = require('node:crypto');
const source = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-relay.js'), 'utf8');
const slice = (from, to) => {
  const start = source.indexOf(from), end = source.indexOf(to, start);
  assert.ok(start >= 0 && end > start, `relay source has ${from}`);
  return source.slice(start, end);
};
const mac = slice('const CLUSTER_SECRET', 'function readCliState');
const sender = `const clusterPost = ({ ${slice('post: async (url, path, body) => {', 'persistHalt:')} }).post;`;
const routes = slice('const clusterRoute = (handler)', "app.get('/api/cluster/status'");

function relay(secret, { cluster = true } = {}) {
  const handlers = {}, handled = [], fetched = [];
  const ctx = {
    crypto, Buffer, console: { error() {} }, process: { env: secret === null ? {} : { INTMAX_CLUSTER_SECRET: secret } },
    fetch: async (url, init) => { fetched.push({ url, init }); return { ok: true, text: async () => '{"ok":true}' }; },
    app: { post: (route, h) => { handlers[route] = h; } },
    cluster: cluster ? Object.fromEntries(['onPropose', 'onSignature', 'onMissing', 'onHalt'].map((name) => [name, async (body) => { handled.push([name, body]); return { ok: true }; }])) : null,
  };
  vm.createContext(ctx);
  vm.runInContext(mac + sender + routes, ctx);
  const deliver = async (route, body, headers) => {
    let status = 200, answer = null;
    const lower = Object.fromEntries(Object.entries(headers || {}).map(([k, v]) => [k.toLowerCase(), v]));
    handlers[route]({ path: route, body, get: (name) => lower[name.toLowerCase()] }, { status(n) { status = n; return this; }, json(b) { answer = b; } });
    await new Promise((resolve) => setImmediate(resolve));
    return { status, answer };
  };
  return { ctx, deliver, handled, fetched, post: (url, route, body) => vm.runInContext('clusterPost', ctx)(url, route, body) };
}

test('a peer request signed by the sending side is accepted; the same request unsigned is not', async () => {
  const a = relay('shared'), b = relay('shared');
  const body = { channel: 7, nextDigest: '0xd1', since: 1, missing: [2], nested: { z: 1, a: [1, 'x', null] } };
  await a.post('http://peer:8001/', '/api/cluster/halt', body);
  const { url, init } = a.fetched[0];
  assert.equal(url, 'http://peer:8001/api/cluster/halt');
  // The peer sees the parsed body, as express hands it over.
  const ok = await b.deliver('/api/cluster/halt', JSON.parse(init.body), init.headers);
  assert.equal(ok.status, 200);
  assert.deepEqual(JSON.parse(JSON.stringify(b.handled)), [['onHalt', body]]);
  for (const route of ['/api/cluster/propose', '/api/cluster/signature', '/api/cluster/missing', '/api/cluster/halt']) {
    const refused = await b.deliver(route, body, {});
    assert.equal(refused.status, 403, route);
  }
  assert.equal(b.handled.length, 1, 'no unsigned request reached the cluster');
});

test('a signature for another route, another body, another secret or an old timestamp is refused', async () => {
  const a = relay('shared'), b = relay('shared'), other = relay('not-shared');
  const body = { channel: 7, nextDigest: '0xd1' };
  await a.post('http://peer', '/api/cluster/propose', body);
  const { init } = a.fetched[0];
  assert.equal((await b.deliver('/api/cluster/halt', body, init.headers)).status, 403, 'another route');
  assert.equal((await b.deliver('/api/cluster/propose', { ...body, channel: 8 }, init.headers)).status, 403, 'another body');
  assert.equal((await other.deliver('/api/cluster/propose', body, init.headers)).status, 403, 'another secret');
  const old = String(Date.now() - 6 * 60 * 1000);
  const stale = { 'x-intmax-cluster-timestamp': old,
    'x-intmax-cluster-signature': crypto.createHmac('sha256', 'shared').update(`/api/cluster/propose|${old}|${JSON.stringify(body)}`).digest('hex') };
  assert.equal((await b.deliver('/api/cluster/propose', body, stale)).status, 403, 'outside the 5-minute window');
  assert.equal(b.handled.length + other.handled.length, 0);
  assert.equal((await b.deliver('/api/cluster/propose', body, init.headers)).status, 200, 'the untouched request passes');
});

test('without INTMAX_CLUSTER_SECRET a host neither accepts nor sends a peer request', async () => {
  const bare = relay(null);
  assert.equal((await bare.deliver('/api/cluster/halt', { channel: 7 }, {})).status, 503);
  // An HMAC under the empty key is not a credential.
  const ts = String(Date.now());
  const empty = { 'x-intmax-cluster-timestamp': ts, 'x-intmax-cluster-signature': crypto.createHmac('sha256', '').update(`/api/cluster/halt|${ts}|{"channel":7}`).digest('hex') };
  assert.equal((await bare.deliver('/api/cluster/halt', { channel: 7 }, empty)).status, 503);
  await assert.rejects(bare.post('http://peer', '/api/cluster/halt', { channel: 7 }), /INTMAX_CLUSTER_SECRET is unset/);
  assert.deepEqual([bare.handled.length, bare.fetched.length], [0, 0]);
  assert.equal((await relay('shared', { cluster: false }).deliver('/api/cluster/halt', {}, {})).status, 404);
});

// hunt-3 H6-02: the 24 h halt auto-close must not hand the CLI a state version as `CLOSE_SV`
// (the CLI reads that variable as the settlement verifier address and refuses a mismatch).
test('H6-02: the halt auto-close runs `close` with the ACTIVE binding\'s verifier, not a state version', async () => {
  const body = slice('onAutoClose: (ch, info) => withLock(ch, () => {', '}) : null;');
  const runs = [];
  const ctx = {
    console: { error() {} }, Date, Number, String, JSON, Object, Error, process: { env: {} }, RPC: 'http://rpc',
    autoCloseNotBefore: new Map(), withLock: (_ch, fn) => fn(),
    readCliState: () => ({ settlement_binding: { manager: '0xmanager' } }),
    readSnapshot: () => ({ state: { balanceState: { stateVersion: 41 } } }),
    cli: (ch, args, env) => { runs.push({ ch, args, env }); return 'ok'; },
    closeTimingRefusal: () => null, postedHeadAwaitingFinalization: () => null, postedHeadCloseSubmitted: () => null,
  };
  vm.createContext(ctx);
  const handlers = vm.runInContext(`({ ${body} })`, ctx);
  const out = handlers.onAutoClose(7, { since: 1, missing: [2] });
  assert.equal(out.stateVersion, 41);
  assert.deepEqual(JSON.parse(JSON.stringify(runs)), [{ ch: 7, args: ['close', '0xmanager', 'http://rpc'] }]);
  assert.equal(runs[0].env === undefined || !('CLOSE_SV' in runs[0].env), true);
});
