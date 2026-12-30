'use strict';
// Subjective finality of an inter-channel credit (owner decision 2026-12-19): the destination's
// signer is shown the publication directories of this host's block producer
// (`cosign-inter-credit --source-validity=<dir>`). api/lib/wallet-l1.js names them.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'source-validity-'));
process.env.CONTRACTS_DIR = path.join(root, 'contracts');
process.env.INTMAX_WORK_DIR = path.join(root, 'work');
const walletL1 = require('../../api/lib/wallet-l1');
const da = path.join(root, 'proof-da-output');
const id = (c) => '0x' + c.repeat(64);

function candidate(c, files, ageSecs) {
  const dir = path.join(da, 'wallet-validity-' + id(c));
  fs.mkdirSync(dir, { recursive: true });
  for (const name of files) {
    fs.writeFileSync(path.join(dir, name), 'x');
    const at = new Date(Date.now() - ageSecs * 1000);
    fs.utimesSync(path.join(dir, name), at, at);
  }
  return dir;
}

test('no publication directory: nothing to show (the credit waits for L1 finalization)', () => {
  assert.deepEqual(walletL1.sourceValidityDirs(), []);
});

test('only directories that hold the proof and its public inputs are named, newest first, a bounded number', (t) => {
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const complete = ['candidate.json', 'proof.bin', 'vpis.json'];
  const a = candidate('a', complete, 500), b = candidate('b', complete, 100);
  candidate('c', ['candidate.json', 'proof.bin'], 10);            // written by an older build: no public inputs
  candidate('d', ['candidate.json'], 5);                          // not written yet
  fs.mkdirSync(path.join(da, 'pw-payout-' + id('e')));            // another kind of artifact
  fs.writeFileSync(path.join(da, 'wallet-validity-config-2_4_8_16-06180aca732f79b5.json'), '{}');
  assert.deepEqual(walletL1.sourceValidityDirs(), [b, a]);
  assert.ok(walletL1.sourceValidityDirs().every(path.isAbsolute));
  const more = ['1', '2', '3', '4'].map((c, i) => candidate(c, complete, 50 - i));
  assert.deepEqual(walletL1.sourceValidityDirs(), [more[3], more[2], more[1], more[0]], 'the four newest');
});
