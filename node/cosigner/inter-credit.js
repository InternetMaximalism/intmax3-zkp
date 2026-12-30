'use strict';
// Phase 2 of an inter-channel transfer for the co-signer daemon (hunt-2 T1-5, 2026-12-18).
//
// `cosign-inter-transfer` signs the SOURCE debit only and leaves a package in the destination's
// `pending_inter_credits/`. The destination's sig-cluster imports it with `cosign-inter-credit`,
// which signs only once its own Rollup read shows the source block is posted on L1. This module
// is the daemon's driver of that command: on a timer it presents every package of ITS channel
// again. Nothing here waits for L1 and nothing here decides anything: the CLI is the gate.
//
//   exit 0  applied (or already applied): the CLI retired the package
//   exit 3  the source block is not posted yet, or the Rollup could not be read: nothing was
//           signed or written; presented again after RETRY_MS
//   other   refused: logged as an error, presented again after RETRY_MS (a refusal can be
//           temporary, e.g. the channel is frozen), never removed by this code
const fs = require('fs');
const path = require('path');

const PENDING_CREDIT_DIR = 'pending_inter_credits';
const PACKAGE = /^([0-9a-f]{64})\.json$/;
const RETRY_MS = Number(process.env.INTMAX_INTER_CREDIT_RETRY_MS || 30000);
const CREDIT_NOT_POSTED_EXIT = 3;

const lastAttempt = new Map(); // `${channel}:${txHash}` -> ms

async function importPendingInterCredits({ ch, cli, log, now = Date.now }) {
  let names = [];
  try { names = fs.readdirSync(path.join(ch.workDir, PENDING_CREDIT_DIR)); } catch (e) { return []; }
  const out = [];
  for (const name of names.sort()) {
    const match = PACKAGE.exec(name);
    if (!match) continue; // handoff files, temp files of an atomic write
    const txHash = `0x${match[1]}`;
    const key = `${ch.id}:${txHash}`;
    if (now() - (lastAttempt.get(key) || -Infinity) < RETRY_MS) continue;
    lastAttempt.set(key, now());
    try {
      await cli.run(ch.id, ch.workDir, ['cosign-inter-credit', path.join(PENDING_CREDIT_DIR, name)]);
      lastAttempt.delete(key);
      log.info({ event: 'INTER_CREDIT_IMPORTED', channel: ch.id, txHash });
      out.push({ txHash, status: 'imported' });
    } catch (e) {
      const error = String((e && (e.stderr || e.message)) || e).slice(-600);
      if (e && e.code === CREDIT_NOT_POSTED_EXIT) {
        // The CLI names why it waits (stdout JSON `cause`): source_not_posted / source_not_final
        // are retried; l1_unreadable (RPC down, wrong chain id, cast missing) needs an operator.
        const cause = (/"cause"\s*:\s*"([a-z0-9_]+)"/.exec(String((e && e.stdout) || '')) || [])[1] || null;
        if (cause === 'l1_unreadable') log.error({ event: 'INTER_CREDIT_L1_UNREADABLE', channel: ch.id, txHash, error });
        else log.info({ event: 'INTER_CREDIT_AWAITING_POST', channel: ch.id, txHash, cause, error });
        out.push({ txHash, status: 'awaiting_post', ...(cause ? { cause } : {}) });
      } else {
        log.error({ event: 'INTER_CREDIT_REFUSED', channel: ch.id, txHash, error });
        out.push({ txHash, status: 'refused' });
      }
    }
  }
  return out;
}

module.exports = { importPendingInterCredits, PENDING_CREDIT_DIR, RETRY_MS };
