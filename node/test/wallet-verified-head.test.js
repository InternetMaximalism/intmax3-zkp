'use strict';
// The WASM session's record of the cells it verified (wallet_verified_head) must reach the disk
// before the wrapper returns a built payload or an imported head, and must be handed back to the
// next session right after keygen: a claim decrypts only a cell that record accounts for
// (Immunefi #108166).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { Wallet } = require('../common/wallet');

function fakePkg(dir) {
  fs.writeFileSync(path.join(dir, 'intmax3_zkp.js'), `
    const calls = [];
    let record = 'null';
    const bump = (name) => { calls.push(name); record = JSON.stringify({ after: name, n: calls.length }); };
    module.exports = {
      calls,
      wallet_keygen_seeded: () => { calls.push('keygen'); return '{"pkG":"0x01"}'; },
      wallet_set_deployment: () => '0x00',
      wallet_import_view: () => { bump('importView'); return '{"slot":3}'; },
      wallet_send: () => { bump('send'); return '{"anchorDigest":"0x00"}'; },
      wallet_finalize: () => { bump('finalize'); return '{"slot":3}'; },
      wallet_verified_head: () => record,
      wallet_restore_verified_head: (text) => { calls.push('restore:' + text); record = text; },
    };
  `);
}

test('the verified-head record is persisted after each step and restored after keygen', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'verified-head-'));
  fakePkg(dir);
  const file = path.join(dir, 'record.json');
  const seed = 'ab'.repeat(32);

  const first = new Wallet({ pkgDir: dir, verifiedHeadPath: file });
  first.keygen(seed);
  assert.equal(fs.existsSync(file), false, 'nothing to persist before the first import');
  first.setDeployment({ chainId: 31337, rollup: '0x' + '11'.repeat(20) });
  first.importView('{}');
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).after, 'importView');
  first.send(3, { slot: 4, pkG: '0x', pkB: '0x', regevPk: {} }, 1n);
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).after, 'send',
    'a built ciphertext is on disk before its payload is returned');
  first.finalize('{}');
  const saved = fs.readFileSync(file, 'utf8');
  assert.equal(JSON.parse(saved).after, 'finalize');
  assert.equal(fs.statSync(file).mode & 0o077, 0, 'the record is private to the daemon user');

  // A new process: same package module object (require cache), so reset what it saw.
  const mod = require(path.join(dir, 'intmax3_zkp.js'));
  mod.calls.length = 0;
  const second = new Wallet({ pkgDir: dir, verifiedHeadPath: file });
  second.keygen(seed);
  assert.deepEqual(mod.calls, ['keygen', 'restore:' + saved]);
});

test('a WASM build without the record is refused when persistence is configured', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'verified-head-old-'));
  fs.writeFileSync(path.join(dir, 'intmax3_zkp.js'), `
    module.exports = {
      wallet_keygen_seeded: () => '{"pkG":"0x01"}',
      wallet_set_deployment: () => '0x00',
      wallet_import_view: () => '{"slot":3}',
    };
  `);
  const wallet = new Wallet({ pkgDir: dir, verifiedHeadPath: path.join(dir, 'record.json') });
  wallet.keygen('cd'.repeat(32));
  wallet.setDeployment({ chainId: 31337, rollup: '0x' + '22'.repeat(20) });
  assert.throws(() => wallet.importView('{}'), /wallet_verified_head is missing/);
});
