'use strict';
// hunt-3 H5-08: hosting/wallet/rebuild-public-rollup.sh resumes from step markers that do not say
// which build produced them. Its state directory now records the build that started it and a
// different build stops before it reuses anything. The shipped function is run here under bash.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), cp = require('node:child_process');
const script = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/rebuild-public-rollup.sh'), 'utf8');
const start = script.indexOf('same_build() {'), end = script.indexOf('\nsame_build build.revision', start);
assert.ok(start > 0 && end > start, 'the script defines same_build');
const fn = script.slice(start, end);

function run(state, name, identity) {
  return cp.spawnSync('bash', ['-c', `set -euo pipefail\nlog() { echo "$*"; }\nSTATE="$1"\n${fn}\nsame_build "$2" "$3"\necho CONTINUED`, 'bash', state, name, identity], { encoding: 'utf8' });
}

test('the first run records the build; the same build resumes; another build stops', (t) => {
  const state = fs.mkdtempSync(path.join(os.tmpdir(), 'rebuild-state-'));
  t.after(() => fs.rmSync(state, { recursive: true, force: true }));
  const built = 'aaaa  generate_close_fixture\nbbbb  channel_member';
  let r = run(state, 'build.sha256', built);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /CONTINUED/);
  assert.equal(fs.readFileSync(path.join(state, 'build.sha256'), 'utf8'), built + '\n');
  r = run(state, 'build.sha256', built);
  assert.equal(r.status, 0, r.stderr);
  r = run(state, 'build.sha256', 'aaaa  generate_close_fixture\ncccc  channel_member');
  assert.equal(r.status, 1);
  assert.doesNotMatch(r.stdout, /CONTINUED/);
  assert.match(r.stdout, /started by another build \(build\.sha256 differs\)/);
  assert.match(r.stdout, /use a new REBUILD_ARCHIVE name/);
  assert.equal(fs.readFileSync(path.join(state, 'build.sha256'), 'utf8'), built + '\n', 'the record is not replaced');
  // The revision is recorded separately, before anything is built.
  assert.equal(run(state, 'build.revision', 'rev-1').status, 0);
  assert.equal(run(state, 'build.revision', 'rev-2').status, 1);
});

// K4-13: an identity that could not be computed is equal for every build.
test('an empty or unknown build identity stops the run and records nothing', (t) => {
  const state = fs.mkdtempSync(path.join(os.tmpdir(), 'rebuild-state-'));
  t.after(() => fs.rmSync(state, { recursive: true, force: true }));
  for (const identity of ['', 'unknown']) {
    const r = run(state, 'build.sha256', identity);
    assert.equal(r.status, 1, identity);
    assert.doesNotMatch(r.stdout, /CONTINUED/);
    assert.match(r.stdout, /cannot identify this build/);
  }
  assert.deepEqual(fs.readdirSync(state), []);
});

test('the script checks the revision before any step and the binaries before any deploy', () => {
  const revision = script.indexOf('same_build build.revision'), archive = script.indexOf('if [ ! -d "$A" ]; then');
  const binaries = script.indexOf('same_build build.sha256'), relayBuild = script.indexOf('--bin channel_member --bin block_producer_service');
  const deploy = script.indexOf('forge_broadcast "$STATE/rollup.log"'), backing = script.indexOf('setup-backing "$RPC" "$ROLLUP"');
  assert.ok(revision > 0 && revision < archive, 'before the old state is archived or the relay stopped');
  assert.ok(binaries > relayBuild && binaries < deploy && binaries < backing, 'after the builds, before the rollup deploy');
  for (const name of ['generate_*_fixture', 'channel_member', 'block_producer_service']) assert.ok(script.slice(binaries, binaries + 400).includes(name), name);
});
