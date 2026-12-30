'use strict';
// hunt-3 H4-03: a deposit the CLI REFUSES must not stop the chain watcher (and with it every
// channel of the host). Only a failure to run the CLI still holds the event.
const test = require('node:test'), assert = require('node:assert/strict');
const { handleDepositImport } = require('../cosigner/branches/deposit');
const TX = '0x' + 'ab'.repeat(32);

function context(failure) {
  const actions = new Map(), alerts = [];
  let runs = 0;
  return {
    actions, alerts, runs: () => runs,
    ctx: {
      ch: { id: 7, workDir: '/nowhere' }, rpc: 'http://127.0.0.1:8545', log: { info() {} },
      cli: { readJson() { throw new Error('none'); }, async run() { runs += 1; throw failure; } },
      alert: { raise: async (level, channel, code, message) => { alerts.push({ level, channel, code, message }); } },
      store: {
        claimAction: (id) => { if (actions.get(id)) return false; actions.set(id, 'claimed'); return true; },
        completeAction: (id, outcome) => actions.set(id, outcome),
        releaseAction: (id) => actions.delete(id),
        findTicket: () => null, upsertTicket() {},
      },
    },
  };
}

test('a deposit the CLI refuses is recorded and alerted, and the watcher goes on', async () => {
  const h = context(Object.assign(new Error('refused'), { code: 1, stderr: 'error: SIGNER-INDEPENDENT EXIT REQUIRED: refusing L1DepositImport before signature release' }));
  await handleDepositImport({ txHash: TX }, h.ctx); // resolves: the poll advances past this log
  assert.equal(h.actions.get(`deposit-import:${TX}`), 'refused');
  assert.deepEqual(h.alerts.map(a => [a.level, a.code]), [['fault', 'DEPOSIT_IMPORT_REFUSED']]);
  // Seen again (a re-poll, a restart): the CLI is not run again.
  await handleDepositImport({ txHash: TX }, h.ctx);
  assert.equal(h.runs(), 1);
});

test('a CLI that could not run (spawn error, timeout) still holds the event for a retry', async () => {
  for (const code of ['ENOENT', null, undefined]) {
    const h = context(Object.assign(new Error('spawn failed'), { code }));
    await assert.rejects(handleDepositImport({ txHash: TX }, h.ctx), /spawn failed/);
    assert.equal(h.actions.has(`deposit-import:${TX}`), false, 'released for the next poll');
    assert.deepEqual(h.alerts.map(a => a.code), ['DEPOSIT_IMPORT_FAILED']);
  }
});
