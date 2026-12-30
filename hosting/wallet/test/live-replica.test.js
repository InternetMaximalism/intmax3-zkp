'use strict';
// Unit test of the standby-replica exchange (api/lib/live-replica.js): a signed bundle is stored,
// a tampered or unsigned one is refused, a journal-generation rollback is refused, and
// ensureReplicated reports whether a peer holds the current state. No daemon, no relay.
//   node --test hosting/wallet/test/live-replica.test.js
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'live-replica-'));
process.env.INTMAX_WORK_DIR = WORK;
process.env.INTMAX_CLUSTER_SECRET = 'test-secret';
process.env.INTMAX_REPLICA_ROOT = path.join(WORK, 'replica');
process.env.INTMAX_CHANNELS = '7';

const producer = require('../../../api/lib/block-producer');
const replica = require('../../../api/lib/live-replica');

const SELF = 'http://self:8001';
const PEER = 'http://peer:8001';

function seed(generation) {
  fs.mkdirSync(path.dirname(producer.JOURNAL), { recursive: true });
  fs.writeFileSync(producer.JOURNAL, JSON.stringify({ magic: 'x', generation, entries: [] }));
  const snap = producer.liveSnapshotPath(7);
  fs.mkdirSync(path.dirname(snap), { recursive: true });
  fs.writeFileSync(snap, Buffer.concat([Buffer.from('IMLIVEBALANCE001'), Buffer.alloc(40, generation)]));
  fs.mkdirSync(path.join(WORK, 'ch7'), { recursive: true });
  fs.writeFileSync(path.join(WORK, 'ch7', 'channel_backing.json'), JSON.stringify({ deposit_salt: 's', generation }));
}

// Capture what the sender posts and feed it to a receiver configured as the peer.
const posted = [];
global.fetch = async (url, init) => {
  posted.push({ url, init });
  replica.configure({ selfUrl: PEER, peers: [{ url: SELF }], log: { error() {} } });
  try {
    const out = replica.receive(JSON.parse(init.body), init.headers['x-intmax-replica-signature']);
    return { ok: true, status: 200, text: async () => JSON.stringify(out) };
  } catch (e) {
    return { ok: false, status: e.status || 500, text: async () => e.message };
  } finally {
    replica.configure({ selfUrl: SELF, peers: [{ url: PEER }], log: { error() {} } });
  }
};

test('a signed bundle is stored on the peer and acknowledged', async () => {
  seed(3);
  replica.configure({ selfUrl: SELF, peers: [{ url: PEER }], log: { error() {} } });
  assert.equal(replica.enabled(), true);
  const r = await replica.replicate(7, 'test', { sync: true });
  assert.deepEqual(r.acked, [PEER]);
  assert.deepEqual(r.failed, []);
  const held = replica.held();
  assert.equal(held.length, 1);
  assert.equal(held[0].channel, 7);
  assert.equal(held[0].journalGeneration, 3);
  const dir = path.join(process.env.INTMAX_REPLICA_ROOT, replica.hostKey(SELF));
  assert.ok(fs.existsSync(path.join(dir, 'producer', 'journal.json')));
  assert.ok(fs.existsSync(path.join(dir, 'producer', 'live', 'channel-7', 'balance.snapshot')));
  assert.ok(fs.existsSync(path.join(dir, 'ch7', 'channel_backing.json')));
  assert.equal(fs.statSync(path.join(dir, 'producer', 'live', 'channel-7', 'balance.snapshot')).mode & 0o777, 0o600);
  // Unchanged state is not shipped again.
  const again = await replica.replicate(7, 'test', { sync: true });
  assert.equal(again.skipped, 'already replicated');
  assert.equal(await replica.ensureReplicated(7, 'test'), true);
});

test('pending inter-channel credits are shipped with the channel and never deleted on the standby', async () => {
  // hunt-2 T1-5: between the source's debit and the destination's import the package is the
  // destination's copy of the signed debit; a standby without it could not import the credit.
  replica.configure({ selfUrl: SELF, peers: [{ url: PEER }], log: { error() {} } });
  const stem = 'ab'.repeat(32);
  const pending = path.join(WORK, 'ch7', 'pending_inter_credits');
  fs.mkdirSync(pending, { recursive: true });
  fs.writeFileSync(path.join(pending, `${stem}.json`), JSON.stringify({ magic: 'INTMAX_PENDING_INTER_CREDIT' }));
  fs.writeFileSync(path.join(pending, `${stem}.handoff.json`), JSON.stringify({ sourceChannelId: 8 }));
  fs.writeFileSync(path.join(pending, `${stem}.json.tmp-1-2`), 'torn write');
  const r = await replica.replicate(7, 'pending credit', { sync: true });
  assert.deepEqual(r.acked, [PEER]);
  const held = path.join(process.env.INTMAX_REPLICA_ROOT, replica.hostKey(SELF), 'ch7', 'pending_inter_credits');
  assert.deepEqual(fs.readdirSync(held).sort(), [`${stem}.handoff.json`, `${stem}.json`]);
  assert.equal(fs.statSync(path.join(held, `${stem}.json`)).mode & 0o777, 0o600);
  // The sender imports the credit and retires its files; the standby keeps its copy (the import
  // is idempotent, so a stale package there is retired by the replay ledger after a failover).
  fs.rmSync(pending, { recursive: true });
  const after = await replica.replicate(7, 'credit imported', { sync: true });
  assert.deepEqual(after.acked, [PEER]);
  assert.deepEqual(fs.readdirSync(held).sort(), [`${stem}.handoff.json`, `${stem}.json`]);
});

test('a bundle with a wrong signature, a tampered file or a stale generation is refused', async () => {
  replica.configure({ selfUrl: PEER, peers: [{ url: SELF }], log: { error() {} } });
  const body = JSON.parse(posted[0].init.body);
  const sig = posted[0].init.headers['x-intmax-replica-signature'];
  assert.throws(() => replica.receive(body, 'deadbeef'), /signature mismatch/);
  const tampered = JSON.parse(JSON.stringify(body));
  tampered.files['ch7/channel_backing.json'].base64 = Buffer.from('{}').toString('base64');
  assert.throws(() => replica.receive(tampered, sig), /does not match its digest/);
  const stranger = { ...body, from: 'http://stranger:1' };
  assert.throws(() => replica.receive(stranger, sig), /not a configured peer/);
  // Rollback: a generation-2 bundle after the held generation 3.
  replica.configure({ selfUrl: SELF, peers: [{ url: PEER }], log: { error() {} } });
  seed(2);
  const r = await replica.replicate(7, 'rollback', { sync: true });
  assert.deepEqual(r.acked, []);
  assert.match(r.failed[0].error, /behind the held 3/);
});

// ── hunt-3 H5-05 ───────────────────────────────────────────────────────────────────────────────
// What a holder of the cluster secret (one host of N) could do: sign any bundle.
function forge(mutate) {
  const crypto = require('crypto');
  const bundle = JSON.parse(posted[0].init.body);
  bundle.sentAt = Date.now();
  mutate(bundle);
  const file = (text) => { const bytes = Buffer.from(text); return { sha256: crypto.createHash('sha256').update(bytes).digest('hex'), base64: bytes.toString('base64') }; };
  for (const [rel, value] of Object.entries(bundle.files)) if (typeof value === 'string') bundle.files[rel] = file(value);
  const h = crypto.createHash('sha256');
  for (const rel of Object.keys(bundle.files).sort()) h.update(rel).update('\0').update(bundle.files[rel].sha256).update('\n');
  const mac = (text) => crypto.createHmac('sha256', 'test-secret').update(text).digest('hex');
  const core = `${bundle.channel}|${bundle.sentAt}|${bundle.journalGeneration}|${h.digest('hex')}`;
  return { bundle, signature: mac(`${core}|${bundle.from}`), signatureWithoutFrom: mac(core) };
}

test('H5-05: a correctly signed bundle may carry only the journal, the snapshot, known sidecars and pending credits of ITS channel', () => {
  replica.configure({ selfUrl: PEER, peers: [{ url: SELF }], log: { error() {} } });
  const dir = path.join(process.env.INTMAX_REPLICA_ROOT, replica.hostKey(SELF));
  for (const rel of ['ch7/cli_state.json', 'ch7/settlement.json', 'ch8/channel_backing.json', 'producer/x',
    'producer/live/channel-8/balance.snapshot', 'manifest-ch8.json', 'ch7/pending_inter_credits/evil.json',
    `ch7/pending_inter_credits/${'ab'.repeat(32)}.json/x`, `ch7/sub/channel_backing.json`]) {
    const { bundle, signature } = forge((b) => { b.files[rel] = '{"planted":true}'; });
    assert.throws(() => replica.receive(bundle, signature), /bad replica path/, rel);
    assert.equal(fs.existsSync(path.join(dir, ...rel.split('/'))), false, rel);
  }
  // The same bundle without the extra name is accepted: the refusal above is the path rule.
  const honest = forge(() => {});
  assert.equal(replica.receive(honest.bundle, honest.signature).stored, true);
});

test('H5-05: `from` is inside the MAC', () => {
  replica.configure({ selfUrl: PEER, peers: [{ url: SELF }, { url: 'http://third:8001' }], log: { error() {} } });
  const { bundle, signature, signatureWithoutFrom } = forge(() => {});
  assert.throws(() => replica.receive(bundle, signatureWithoutFrom), /signature mismatch/, 'the pre-fix signed string');
  // A captured bundle cannot be re-filed under another configured peer's directory.
  assert.throws(() => replica.receive({ ...bundle, from: 'http://third:8001' }, signature), /signature mismatch/);
  assert.equal(fs.existsSync(path.join(process.env.INTMAX_REPLICA_ROOT, replica.hostKey('http://third:8001'))), false);
});

test('H5-05: promote installs no name a bundle may not carry, and never replaces a backing that names another recipient', () => {
  const key = replica.hostKey(SELF);
  const dir = path.join(process.env.INTMAX_REPLICA_ROOT, key);
  const manifestFile = path.join(dir, 'manifest-ch7.json');
  const manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8'));
  const local = path.join(WORK, 'ch7', 'channel_backing.json');
  const before = fs.readFileSync(local, 'utf8');
  // (a) a replica stored by an older build holds a planted CLI state.
  fs.writeFileSync(path.join(dir, 'ch7', 'cli_state.json'), '{"planted":true}');
  fs.writeFileSync(manifestFile, JSON.stringify({ ...manifest, files: { ...manifest.files, 'ch7/cli_state.json': 'x', 'producer/zz': 'y' } }));
  assert.throws(() => replica.promote(7, key), /may not carry: ch7\/cli_state\.json/);
  assert.equal(fs.existsSync(path.join(WORK, 'ch7', 'cli_state.json')), false);
  // (b) an allowed name with another deposit recipient / rollup than this host's backing.
  fs.writeFileSync(manifestFile, JSON.stringify(manifest));
  for (const [mine, theirs, what] of [
    [{ rollup: '0xAA', deposit_recipient: '0x01' }, { rollup: '0xaa', deposit_recipient: '0x02' }, /another deposit_recipient/],
    [{ rollup: '0xAA', deposit_recipient: '0x01' }, { rollup: '0xbb', deposit_recipient: '0x01' }, /another rollup/],
  ]) {
    fs.writeFileSync(local, JSON.stringify(mine));
    fs.writeFileSync(path.join(dir, 'ch7', 'channel_backing.json'), JSON.stringify(theirs));
    assert.throws(() => replica.promote(7, key), what);
    assert.deepEqual(JSON.parse(fs.readFileSync(local, 'utf8')), mine);
  }
  // The same backing (letter case aside) passes this test and reaches the existing guards.
  fs.writeFileSync(path.join(dir, 'ch7', 'channel_backing.json'), JSON.stringify({ rollup: '0xaa', deposit_recipient: '0x01' }));
  assert.throws(() => replica.promote(7, key), /already has a live snapshot on this host/);
  fs.writeFileSync(local, before);
});

test('without INTMAX_CLUSTER_SECRET nothing is shipped and ensureReplicated says so', async () => {
  delete require.cache[require.resolve('../../../api/lib/live-replica')];
  process.env.INTMAX_CLUSTER_SECRET = '';
  const fresh = require('../../../api/lib/live-replica');
  fresh.configure({ selfUrl: SELF, peers: [{ url: PEER }], log: { error() {} } });
  assert.equal(fresh.enabled(), false);
  assert.deepEqual(await fresh.replicate(7, 'x', { sync: true }), { skipped: 'no secret' });
  assert.equal(await fresh.ensureReplicated(7, 'x'), false);
});
