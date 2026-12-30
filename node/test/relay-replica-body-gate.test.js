'use strict';
// K4-04: /api/cluster/live-replica takes bodies up to 1 GB. The relay answers a caller that is not
// a cluster peer BEFORE the body parser runs: 404 without the cluster, 403 without the header MAC
// under INTMAX_CLUSTER_SECRET.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const relay = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-relay.js'), 'utf8');
const start = relay.indexOf("app.post('/api/cluster/live-replica'");
const route = relay.slice(start, relay.indexOf("app.get('/api/cluster/replica-status'", start));

function loadReplica(secret, root) {
  const file = require.resolve('../../api/lib/live-replica');
  delete require.cache[file];
  const before = [process.env.INTMAX_CLUSTER_SECRET, process.env.INTMAX_REPLICA_ROOT];
  process.env.INTMAX_CLUSTER_SECRET = secret;
  if (root) process.env.INTMAX_REPLICA_ROOT = root;
  try { return require(file); } finally {
    for (const [i, name] of ['INTMAX_CLUSTER_SECRET', 'INTMAX_REPLICA_ROOT'].entries()) {
      if (before[i] === undefined) delete process.env[name]; else process.env[name] = before[i];
    }
    delete require.cache[file];
  }
}

function deliver({ cluster, liveReplica, gate }) {
  let handlers;
  const parsed = [];
  const ctx = {
    cluster,
    liveReplica: { ...liveReplica, receive: () => ({ stored: true }) },
    express: { json: ({ limit }) => (req, res, next) => { parsed.push(limit); next(); } },
    app: { post: (_path, ...h) => { handlers = h; } },
  };
  vm.createContext(ctx);
  vm.runInContext(route, ctx);
  const res = { statusCode: 200, body: null, status(code) { this.statusCode = code; return this; }, json(body) { this.body = body; return this; } };
  const req = { body: {}, get: (name) => (name === 'x-intmax-replica-gate' ? gate : undefined) };
  let i = 0;
  const next = () => handlers[i++](req, res, next);
  next();
  return { status: res.statusCode, parsed };
}

test('the 1 GB replica body is parsed only for a caller that holds the cluster secret', () => {
  const liveReplica = loadReplica('shared-secret');
  const good = liveReplica.gateHeader();
  assert.deepEqual(deliver({ cluster: null, liveReplica, gate: good }), { status: 404, parsed: [] }, 'cluster mode off');
  assert.deepEqual(deliver({ cluster: {}, liveReplica, gate: undefined }), { status: 403, parsed: [] }, 'no header');
  assert.deepEqual(deliver({ cluster: {}, liveReplica, gate: `${Date.now()}.${'0'.repeat(64)}` }), { status: 403, parsed: [] });
  assert.deepEqual(deliver({ cluster: {}, liveReplica, gate: loadReplica('other-secret').gateHeader() }), { status: 403, parsed: [] });
  assert.deepEqual(deliver({ cluster: {}, liveReplica, gate: liveReplica.gateHeader(Date.now() - 6 * 60 * 1000) }), { status: 403, parsed: [] }, 'stale');
  assert.deepEqual(deliver({ cluster: {}, liveReplica, gate: good }), { status: 200, parsed: ['1gb'] });
  // A host without the secret opens the gate for nobody, and the sender attaches the header.
  assert.equal(loadReplica('').gateOpen(loadReplica('').gateHeader()), false);
  const sender = fs.readFileSync(path.join(__dirname, '../../api/lib/live-replica.js'), 'utf8');
  assert.match(sender, /'x-intmax-replica-gate': gateHeader\(\)/);
});

// K4-08: a captured bundle is valid for five minutes; an older bundle of the same journal
// generation must not overwrite the newer replica.
test('a replica bundle older than the held one is refused', () => {
  const crypto = require('node:crypto'), os = require('node:os');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'intmax-replica-'));
  try {
    const secret = 'shared-secret', from = 'http://peer:8001';
    const liveReplica = loadReplica(secret, root);
    liveReplica.configure({ selfUrl: 'http://self:8001', peers: [{ url: from }], log: console });
    const sha = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');
    const bundle = (sentAt, marker) => {
      const raw = {
        'producer/journal.json': Buffer.from(JSON.stringify({ generation: 4 })),
        'producer/live/channel-7/balance.snapshot': Buffer.concat([Buffer.from('IMLIVEBALANCE001', 'ascii'), Buffer.alloc(40, marker)]),
      };
      const files = Object.fromEntries(Object.entries(raw).map(([rel, bytes]) => [rel, { sha256: sha(bytes), base64: bytes.toString('base64') }]));
      const digest = crypto.createHash('sha256');
      for (const rel of Object.keys(files).sort()) digest.update(rel).update('\0').update(files[rel].sha256).update('\n');
      const body = { schemaVersion: 1, channel: 7, from, sentAt, journalGeneration: 4, files };
      const signature = crypto.createHmac('sha256', secret).update(`7|${sentAt}|4|${digest.digest('hex')}|${from}`).digest('hex');
      return [body, signature];
    };
    const now = Date.now();
    assert.equal(liveReplica.receive(...bundle(now - 60_000, 1)).stored, true);
    assert.equal(liveReplica.receive(...bundle(now - 30_000, 2)).stored, true);
    assert.throws(() => liveReplica.receive(...bundle(now - 60_000, 1)), (e) => e.status === 409 && /older than the held one/.test(e.message));
    const held = fs.readFileSync(path.join(root, liveReplica.hostKey(from), 'producer', 'live', 'channel-7', 'balance.snapshot'));
    assert.equal(held[16], 2, 'the newer snapshot is still the one held');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
