'use strict';
// hunt-3 H1-C1 (launcher half): the producer daemon checks channel heads against a deployment
// digest only when started with --l1-chain-id and --l1-rollup. The launcher names the deployment
// on EVERY start, and does not start a daemon it cannot name one for.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), cp = require('node:child_process');
const ROLLUP = '0x' + '3c'.repeat(20);

// Runs api/lib/block-producer.js in a fresh process against a stand-in daemon that records its
// arguments and exits; prints what the launcher did.
function launch(env, setup = '') {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'producer-args-'));
  const bin = path.join(work, 'daemon.sh');
  fs.writeFileSync(bin, `#!/bin/sh\nprintf '%s\\n' "$@" > "${work}/argv"\nexit 0\n`, { mode: 0o755 });
  const script = `
    const producer = require(${JSON.stringify(path.resolve(__dirname, '../../api/lib/block-producer.js'))});
    ${setup}
    producer.status().then(() => console.log('ANSWERED'), (e) => console.log('ERROR ' + String(e.message).split('\\n')[0]));`;
  const out = cp.spawnSync(process.execPath, ['-e', script], { encoding: 'utf8', timeout: 30000,
    env: { PATH: process.env.PATH, INTMAX_WORK_DIR: work, BLOCK_PRODUCER_BIN: bin, RPC: 'http://127.0.0.1:1', INTMAX_CHANNELS: '7,8', ...env } });
  const argv = fs.existsSync(path.join(work, 'argv')) ? fs.readFileSync(path.join(work, 'argv'), 'utf8').trim().split('\n') : null;
  return { work, argv, stdout: out.stdout, stderr: out.stderr };
}
const flag = (argv, name) => argv[argv.indexOf(name) + 1];

test('a daemon without validity publication is still started with its deployment', (t) => {
  const r = launch({ L1_CHAIN_ID: '11155111', L1_ROLLUP: ROLLUP });
  t.after(() => fs.rmSync(r.work, { recursive: true, force: true }));
  assert.ok(r.argv, r.stdout + r.stderr);
  assert.deepEqual([flag(r.argv, '--l1-chain-id'), flag(r.argv, '--l1-rollup')], ['11155111', ROLLUP]);
  assert.equal(r.argv.includes('--validity-snapshot'), false);
});

test('configured but not yet activated validity publication names the same deployment', (t) => {
  const r = launch({}, `producer.configureLocalValidity({ chainId: 11155111, rollup: ${JSON.stringify(ROLLUP)}, snapshot: 's', prover: 'p', rpc: 'r', codeHash: 'h' });`);
  t.after(() => fs.rmSync(r.work, { recursive: true, force: true }));
  assert.ok(r.argv, r.stdout + r.stderr);
  assert.deepEqual([flag(r.argv, '--l1-chain-id'), flag(r.argv, '--l1-rollup')], ['11155111', ROLLUP]);
  assert.equal(r.argv.includes('--validity-snapshot'), false, 'not activated yet');
});

test('with neither, the rollup comes from this host\'s channel backing; the chain id is never guessed', (t) => {
  // The chain id is known, the rollup is read from the first channel that has a backing.
  const setup = `
    const fs = require('fs'), path = require('path');
    fs.mkdirSync(path.join(process.env.INTMAX_WORK_DIR, 'ch8'), { recursive: true });
    fs.writeFileSync(path.join(process.env.INTMAX_WORK_DIR, 'ch8', 'channel_backing.json'), JSON.stringify({ rollup: ${JSON.stringify(ROLLUP)} }));`;
  const known = launch({ L1_CHAIN_ID: '31338' }, setup);
  t.after(() => fs.rmSync(known.work, { recursive: true, force: true }));
  assert.ok(known.argv, known.stdout + known.stderr);
  assert.deepEqual([flag(known.argv, '--l1-chain-id'), flag(known.argv, '--l1-rollup')], ['31338', ROLLUP]);
  // No chain id anywhere and an unreachable RPC: no daemon.
  const unknown = launch({}, setup);
  t.after(() => fs.rmSync(unknown.work, { recursive: true, force: true }));
  assert.equal(unknown.argv, null, 'the daemon was not started');
  assert.match(unknown.stdout, /^ERROR /);
});

test('without any deployment the daemon is not started at all', (t) => {
  const r = launch({ L1_CHAIN_ID: '11155111' });
  t.after(() => fs.rmSync(r.work, { recursive: true, force: true }));
  assert.equal(r.argv, null);
  assert.match(r.stdout, /ERROR the block producer is not started without its deployment/);
});
