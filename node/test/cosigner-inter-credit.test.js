'use strict';
// The co-signer daemon's phase-2 driver (node/cosigner/inter-credit.js): every package in the
// channel's pending_inter_credits/ is presented to `cosign-inter-credit`; "not posted yet"
// (exit 3) and a refusal keep the package and are retried after the back-off, never in a tight
// loop; handoff and temp files are not packages.
//   node --test node/test/cosigner-inter-credit.test.js
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { importPendingInterCredits, PENDING_CREDIT_DIR, RETRY_MS } = require('../cosigner/inter-credit');

function setup() {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cosigner-inter-credit-'));
  const dir = path.join(workDir, PENDING_CREDIT_DIR);
  fs.mkdirSync(dir);
  const logs = [];
  const log = { info: (e) => logs.push(['info', e.event]), error: (e) => logs.push(['error', e.event]) };
  return { ch: { id: 8, workDir }, dir, logs, log };
}
const stem = (c) => c.repeat(64);

test('a channel without pending credits runs no CLI', async () => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cosigner-inter-credit-'));
  const cli = { run: async () => { throw new Error('must not run'); } };
  assert.deepEqual(await importPendingInterCredits({ ch: { id: 8, workDir }, cli, log: {} }), []);
});

test('each package is presented once per back-off; exit 3 and refusals keep it', async () => {
  const { ch, dir, logs, log } = setup();
  for (const name of [`${stem('a')}.json`, `${stem('b')}.json`, `${stem('c')}.json`,
    `${stem('a')}.handoff.json`, `${stem('d')}.json.tmp-1-2`, 'notes.txt']) fs.writeFileSync(path.join(dir, name), '{}');
  const calls = [];
  const cli = {
    run: async (channel, cwd, args) => {
      calls.push({ channel, cwd, args });
      const file = path.join(cwd, args[1]);
      if (args[1].includes(stem('a'))) { fs.rmSync(file); return '{"applied":true}'; } // the CLI retires an applied package
      const e = new Error(args[1].includes(stem('b')) ? 'not posted' : 'REFUSED');
      e.code = args[1].includes(stem('b')) ? 3 : 1;
      throw e;
    },
  };
  let t = 1_000_000;
  const now = () => t;
  const first = await importPendingInterCredits({ ch, cli, log, now });
  assert.deepEqual(first, [
    { txHash: `0x${stem('a')}`, status: 'imported' },
    { txHash: `0x${stem('b')}`, status: 'awaiting_post' },
    { txHash: `0x${stem('c')}`, status: 'refused' },
  ]);
  assert.deepEqual(calls.map((c) => c.args), [
    ['cosign-inter-credit', path.join(PENDING_CREDIT_DIR, `${stem('a')}.json`)],
    ['cosign-inter-credit', path.join(PENDING_CREDIT_DIR, `${stem('b')}.json`)],
    ['cosign-inter-credit', path.join(PENDING_CREDIT_DIR, `${stem('c')}.json`)],
  ]);
  assert.ok(calls.every((c) => c.channel === 8 && c.cwd === ch.workDir));
  assert.deepEqual(logs, [['info', 'INTER_CREDIT_IMPORTED'], ['info', 'INTER_CREDIT_AWAITING_POST'], ['error', 'INTER_CREDIT_REFUSED']]);
  // Kept: the two that were not applied. Never removed by the driver.
  assert.ok(fs.existsSync(path.join(dir, `${stem('b')}.json`)) && fs.existsSync(path.join(dir, `${stem('c')}.json`)));
  // Inside the back-off nothing is presented again.
  t += RETRY_MS - 1;
  assert.deepEqual(await importPendingInterCredits({ ch, cli, log, now }), []);
  assert.equal(calls.length, 3);
  // After it, both are.
  t += 1;
  const again = await importPendingInterCredits({ ch, cli, log, now });
  assert.deepEqual(again.map((r) => r.status), ['awaiting_post', 'refused']);
  assert.equal(calls.length, 5);
});

// FIX_R2 "for JS": exit 3 names its cause on stdout; an unreadable L1 is an error, not a quiet retry.
test('an unreadable L1 is logged as an error; the other pending causes stay informational', async () => {
  const { ch, dir, logs, log } = setup();
  for (const c of ['a', 'b']) fs.writeFileSync(path.join(dir, `${stem(c)}.json`), '{}');
  const cli = { run: async (_channel, _cwd, args) => {
    const cause = args[1].includes(stem('a')) ? 'l1_unreadable' : 'source_not_final';
    throw Object.assign(new Error('pending'), { code: 3, stdout: `{"applied":false,"pending":true,"cause":"${cause}","reason":"x"}\n` });
  } };
  const out = await importPendingInterCredits({ ch, cli, log, now: () => 5_000_000 });
  assert.deepEqual(out, [
    { txHash: `0x${stem('a')}`, status: 'awaiting_post', cause: 'l1_unreadable' },
    { txHash: `0x${stem('b')}`, status: 'awaiting_post', cause: 'source_not_final' },
  ]);
  assert.deepEqual(logs, [['error', 'INTER_CREDIT_L1_UNREADABLE'], ['info', 'INTER_CREDIT_AWAITING_POST']]);
  assert.ok(fs.existsSync(path.join(dir, `${stem('a')}.json`)), 'kept for the retry');
});
