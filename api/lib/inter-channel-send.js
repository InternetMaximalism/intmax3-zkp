'use strict';
const path = require('path');

// Shared daemon-backed inter-channel transfer, in TWO phases since 2026-12-18 (hunt-2 T1-5):
//
//   phase 1 (`interChannelSend`, immediate): the source sig-cluster signs and commits its debit
//     (`cosign-inter-transfer`), the block producer admits the block, the source's live balance
//     settles, its exit kit is installed and the block's publication is started. The destination
//     is only validated; it gets an untrusted pending-credit package and a small handoff record.
//     The send returns here.
//   phase 2 (`completePendingInterCredits`, after the post): the destination sig-cluster imports
//     the credit (`cosign-inter-credit`), which its own signer allows only once it reads on L1
//     that the source block is posted. Retried while the block is not there; resumable after a
//     crash from the files in `<destination>/pending_inter_credits/`.
//
// A destination signs an import only after the source block is on L1, so a block that is never
// posted leaves the destination exactly as it was (no kit-pending head, nothing to roll back).
//
// Extracted so BOTH the production api/ service (routes/inter-channel.js) and the legacy browser
// relay (hosting/wallet/wallet-relay.js) drive the EXACT same crash-recoverable sequence instead
// of the relay re-implementing (and drifting from) this security-critical flow. The legacy relay
// used to 503 inter-channel sends because it signed against the frozen setup-time nonce; this uses
// the resident base-state authority (`authoritativeBaseNonceEnv`) the daemon exposes, so the source
// debit and its base settlement stay consistent across sends.
//
// LOCKING: for `interChannelSend` the caller MUST already hold the per-channel locks for BOTH
// `ch` (source A) and the descriptor's `destinationChannelId` (B) for the whole call — the cursor
// read (`authoritativeBaseNonceEnv`), the in-process co-sign (which reads B to validate the
// credit), producer admission and live settlement must not interleave with another request on
// either channel. `completePendingInterCredits(destination)` needs the DESTINATION's lock only.
// Neither holds a lock while waiting for L1: phase 2 reads the chain once and returns `pending`.

const fs = require('fs');
const { isDeepStrictEqual } = require('node:util');
const { cli, wc, readJson, writeJson } = require('./cli');
const cliHelper = require('./cli');
const producer = require('./block-producer');
const { cliWithPreparedExitKit, installHeadExitKit, acknowledgePreparedExitKit, debitRequestId, signerJournalEnv, OPERATION_FILE: EXIT_KIT_OPERATION_FILE } = require('./exit-kit');
const { flushPublishedHead } = require('./producer-head');

// Only the current destination recovery copy is eligible: a source's older completed send must
// never replace B's later incoming transfer sidecar. This is also the legacy migration trigger.
function matchingDestinationRecovery(destination, result) {
  const incomingPath = wc(destination, 'incoming_inter_transfer.json');
  if (!fs.existsSync(incomingPath) || !result.bBundleApplyState) return false;
  const incoming = readJson(incomingPath);
  return incoming.bBundleApplyState
    && incoming.bBundleApplyState.channelId === destination
    && incoming.bBundleApplyState.digest === result.bBundleApplyState.digest;
}

function archiveVerifiedDestinationRecovery(ch, destination, result, debitPayload, descriptor, producerRequestId) {
  if (!matchingDestinationRecovery(destination, result)) return;
  const recoveryPath = wc(destination, 'incoming_inter_transfer_recovery.json');
  const expected = { sourceChannelId: ch, producerRequestId, debitPayload, descriptor };
  if (fs.existsSync(recoveryPath)) {
    const saved = readJson(recoveryPath);
    // Native sidecars predating the API request-id flag use its deterministic source fallback.
    const savedId = saved.producerRequestId
      ?? producer.stableRequestId('inter', { ch, debitPayload: saved.debitPayload, transferDescriptor: saved.descriptor });
    if (saved.sourceChannelId !== ch || savedId !== producerRequestId
        || !isDeepStrictEqual(saved.debitPayload, debitPayload)
        || !isDeepStrictEqual(saved.descriptor, descriptor)) {
      throw new Error('destination recovery sidecar differs from the verified source transfer; retain both copies for recovery');
    }
    return;
  }
  // Called as soon as the signed result exists, while this exact source/destination pair is
  // locked. The CLI wrote the original signed incoming copy; the daemon phases re-verify.
  writeJson(recoveryPath, expected);
}

// ─── Pending credits (phase 2 inputs), kept in the DESTINATION's directory ──────────────────────
// `<tx>.json`          the CLI's pending-credit package (written by `cosign-inter-transfer`,
//                      removed by `cosign-inter-credit` when the credit is applied). Untrusted:
//                      the destination's signer re-verifies all of it.
// `<tx>.handoff.json`  written here once the source block is admitted and the source settled:
//                      the source channel, its producer request id and the producer's receipt
//                      (the block number is a hint for the destination's L1 read). Removed when
//                      the destination's live receive and exit kit are done.
const PENDING_CREDIT_DIR = 'pending_inter_credits';
const TX_HASH = /^0x[0-9a-fA-F]{64}$/;

function pendingCreditStem(txHash) {
  if (typeof txHash !== 'string' || !TX_HASH.test(txHash)) throw new Error('pending credit needs a 0x + 64 hex tx hash');
  return txHash.slice(2).toLowerCase();
}
function pendingCreditPackagePath(destination, txHash) {
  return wc(destination, path.join(PENDING_CREDIT_DIR, `${pendingCreditStem(txHash)}.json`));
}
function pendingCreditHandoffPath(destination, txHash) {
  return wc(destination, path.join(PENDING_CREDIT_DIR, `${pendingCreditStem(txHash)}.handoff.json`));
}

// Record that the source side of `txHash` is done, so the destination may import it once the
// block is posted. Written only while the package is still there: a credit that is already
// imported needs no handoff.
function writePendingCreditHandoff(ch, destination, descriptor, producerRequestId, blockReceipt) {
  // H5-01: the source debit is committed and admitted when this runs. A handoff that cannot be
  // written is logged (the credit stays `awaiting_source`); it must never fail the caller, which
  // would leave the source operation `prepared` and refuse every later send of the channel.
  try { return writePendingCreditHandoffUnchecked(ch, destination, descriptor, producerRequestId, blockReceipt); }
  catch (e) {
    console.error(`[inter] channel ${destination}: handoff of credit ${descriptor && descriptor.txHash} from channel ${ch} not written: ${String((e && e.message) || e).slice(0, 300)}`);
    return false;
  }
}
function writePendingCreditHandoffUnchecked(ch, destination, descriptor, producerRequestId, blockReceipt) {
  const txHash = descriptor.txHash;
  if (!fs.existsSync(pendingCreditPackagePath(destination, txHash))) return false;
  const file = pendingCreditHandoffPath(destination, txHash);
  if (fs.existsSync(file)) return true;
  writeJson(file, {
    txHash, sourceChannelId: ch, destinationChannelId: destination, producerRequestId,
    // Display only (which member's wallet shows "incoming, pending"); never a gate input.
    recipientSlot: Number.isSafeInteger(descriptor.recipientSlot) ? descriptor.recipientSlot : null,
    blockReceipt, createdAt: Date.now(),
  });
  return true;
}

// H2-06: between the phases the package in the DESTINATION's directory is the only copy of the
// signed debit the destination can import from (the source's `inter_transfer.json` is replaced by
// its next send). The destination's standby gets it now, not at the destination's next own event.
// Never awaited and never allowed to fail the send.
function replicatePendingCredit(destination) {
  try {
    Promise.resolve(require('./live-replica').replicate(destination, 'pending inter-channel credit')).catch(() => {});
  } catch (e) { /* logged by the replica module; the send is not affected */ }
}

// Every credit not yet fully imported into `destination`, oldest first. `packaged` = the CLI has
// not applied it yet; `handoff` = the source side finished. Public summary only (no amounts).
function pendingInterCredits(destination) {
  const dir = wc(destination, PENDING_CREDIT_DIR);
  let names = [];
  try { names = fs.readdirSync(dir); } catch (e) { return []; }
  const byStem = new Map();
  for (const name of names) {
    const match = /^([0-9a-f]{64})(\.handoff)?\.json$/.exec(name);
    if (!match) continue; // temp files of an atomic write, anything foreign
    const entry = byStem.get(match[1]) || { txHash: `0x${match[1]}`, packaged: false, handoff: null };
    if (match[2]) {
      try { entry.handoff = readJson(path.join(dir, name)); } catch (e) { entry.handoff = null; }
    } else {
      entry.packaged = true;
    }
    byStem.set(match[1], entry);
  }
  return [...byStem.values()]
    .map((entry) => {
      const handoff = entry.handoff;
      return {
        ...entry,
        sourceChannelId: handoff ? handoff.sourceChannelId : null,
        recipientSlot: handoff && Number.isSafeInteger(handoff.recipientSlot) ? handoff.recipientSlot : null,
        createdAt: handoff ? handoff.createdAt : null,
        // awaiting_source: the debit is signed but the source side has not finished admission;
        // awaiting_post:   importable as soon as the destination reads the block on L1;
        // importing:       signed by the destination, its live receive / exit kit not done yet
        //                  (or, if the package was removed by hand, `package_missing` on the
        //                  next attempt).
        status: !handoff ? 'awaiting_source' : (entry.packaged ? 'awaiting_post' : 'importing'),
      };
    })
    .sort((a, b) => (a.createdAt || Infinity) - (b.createdAt || Infinity) || a.txHash.localeCompare(b.txHash));
}

function recordCreditAttempt(destination, txHash, patch) {
  const file = pendingCreditHandoffPath(destination, txHash);
  try { writeJson(file, { ...readJson(file), ...patch }); } catch (e) { /* removed meanwhile */ }
}

// A credit that waits for its source block depends on the SOURCE channel's validity publication.
// The publication started when the debit was signed can fail, or die with a restart after the
// source operation was already marked completed, and nothing else starts it again: the credit
// then stayed `awaiting_post` for good (found by the 2026-12-18 public-chain rehearsal). So every
// import attempt that finds the block not posted makes sure the source's publication is running.
// Not awaited (the caller holds the destination's lock; a publication takes minutes): one
// publication per channel is in flight at a time and a head that is already finalized is a no-op.
// Only for a source served from this working tree; any other source is its own host's duty.
function sourceValidityDirs() {
  try { return require('./wallet-l1').sourceValidityDirs(); } catch (e) { return []; }
}
function ensureSourcePublication(source, destination) {
  if (!Number.isSafeInteger(source) || source === destination) return null;
  if (!fs.existsSync(wc(source, 'cli_state.json'))) return null;
  return require('./wallet-l1').publishLater(source, 'an inter-channel credit that waits for this block');
}

// H5-06: a failed import is presented again after a per-credit delay kept in its handoff:
// 30 s, doubling with every failed attempt, at most one hour. Honoured by the periodic sweep only.
const CREDIT_RETRY_MIN_MS = 30 * 1000;
const CREDIT_RETRY_MAX_MS = 3600 * 1000;
function creditBackoff(handoff) {
  const attempts = (Number.isSafeInteger(handoff.attempts) ? handoff.attempts : 0) + 1;
  return { attempts, nextAttemptAt: Date.now() + Math.min(CREDIT_RETRY_MAX_MS, CREDIT_RETRY_MIN_MS * 2 ** Math.min(attempts - 1, 16)) };
}
// The Rollup's posted block count, read at most once per sweep of a destination (null: unreadable).
function postedBlockReader(destination) {
  let read = false, value = null;
  return () => {
    if (read) return value;
    read = true;
    try {
      const helper = cliHelper;
      const n = Number(helper.sh('cast', ['call', helper.rollupOf(destination), 'blockNumber()(uint64)', '--rpc-url', helper.RPC],
        { stdio: 'pipe', timeout: 30000 }).trim().split(/\s+/)[0]);
      value = Number.isSafeInteger(n) ? n : null;
    } catch (e) { value = null; }
    return value;
  };
}

// Phase 2 for ONE pending credit. The caller holds the destination's lock. `sweep` (the periodic
// retry only) = { postedBlock }: no CLI is started for a credit whose source block the Rollup
// does not have yet, nor before the credit's own retry time.
async function completePendingInterCredit(destination, entry, sweep) {
  const { txHash, handoff } = entry;
  if (!handoff) return { txHash, status: 'awaiting_source' };
  if (entry.packaged && sweep) {
    const sourceBlock = handoff.blockReceipt && handoff.blockReceipt.blockNumber;
    if (Number.isSafeInteger(sourceBlock) && sourceBlock > 0) {
      const posted = sweep.postedBlock();
      if (posted === null || posted < sourceBlock) {
        if (posted !== null) ensureSourcePublication(handoff.sourceChannelId, destination);
        return { txHash, status: 'awaiting_post', reason: posted === null ? 'the Rollup could not be read' : `the Rollup is at block ${posted}, the source block is ${sourceBlock}` };
      }
    }
    if (Number(handoff.nextAttemptAt) > Date.now()) {
      return { txHash, status: handoff.lastStatus || 'awaiting_post', reason: `next attempt at ${new Date(Number(handoff.nextAttemptAt)).toISOString()}` };
    }
  }
  if (entry.packaged) {
    // The destination must stand on a head with an exit kit before it can sign a credit: finish
    // whatever of its own is pending first (a previous credit's receive, a deposit, ...).
    await flushPublishedHead(destination);
    const args = ['cosign-inter-credit', path.join(PENDING_CREDIT_DIR, `${pendingCreditStem(txHash)}.json`)];
    // No `--source-block`: the signer reads the anchor block of the source's debit kit itself and
    // refuses (for good) a number that differs from it; the producer receipt's is only a hint.
    // SUBJECTIVE FINALITY: the import needs the source block posted AND either finalized on L1 or
    // the validity proof of every unfinalized candidate up to it verified by the destination's
    // own signer. The proofs are this host's publication directories (public data); for a source
    // published by another host none is here and the credit waits for L1 finalization.
    for (const dir of sourceValidityDirs()) args.push(`--source-validity=${dir}`);
    // H2-06: mark the attempt BEFORE the signer runs. The CLI removes the package only when it
    // applied the credit, so "package gone + attempt marked + no failure recorded" means applied,
    // even after a crash here and a LATER credit replaced the one-entry recovery sidecar below.
    recordCreditAttempt(destination, txHash, { importStartedAt: Date.now() });
    handoff.importStartedAt = Date.now();
    try {
      // The destination's signer anchors the source's exit kit from the producer journal it
      // replays itself, exactly as for its own kits.
      cli(destination, args, signerJournalEnv());
    } catch (e) {
      // Exit status 3: the destination's signer read L1 and the source block is not posted yet
      // (or the read failed). Nothing was signed or written; try again later.
      if (e && e.status === 3) {
        // stdout: {"applied":false,"pending":true,"cause":C,"reason":...} with C = source_not_posted
        // (retry), source_not_final (retry: with the publication directory, or after finalization)
        // or l1_unreadable (RPC down / wrong chain id / cast missing: retrying alone never repairs it).
        let pending = null;
        for (const line of String(e.stdout || '').split('\n').reverse()) {
          try { const parsed = JSON.parse(line); if (parsed && parsed.pending) { pending = parsed; break; } } catch (parseError) { /* not the JSON line */ }
        }
        const cause = pending && typeof pending.cause === 'string' ? pending.cause : null;
        const reason = (pending && typeof pending.reason === 'string' && pending.reason)
          || String(e.stderr || e.stdout || e.message || '').split('\n').filter(Boolean).pop() || 'source block not posted';
        if (cause === 'l1_unreadable') {
          console.error(`[inter] ERROR channel ${destination}: credit ${txHash} cannot be imported because the destination's signer cannot read L1 (operator action: RPC, chain id, cast): ${reason.slice(0, 300)}`);
        }
        recordCreditAttempt(destination, txHash, { lastAttemptAt: Date.now(), lastStatus: 'awaiting_post', lastCause: cause, lastReason: reason.slice(0, 400), importStartedAt: null, ...creditBackoff(handoff) });
        // The source's publication posts the block and then finalizes it (one command): both
        // pending causes are answered by making sure it runs.
        ensureSourcePublication(handoff.sourceChannelId, destination);
        return { txHash, status: 'awaiting_post', ...(cause ? { cause } : {}), reason };
      }
      // Any other refusal concerns THIS credit only (a forged or inconsistent package, a
      // recipient out of capacity, ...). It is kept and reported, and it must not hold the
      // credits behind it: each import is derived independently from the destination's head.
      const reason = String(e && (e.stderr || e.message) || e).slice(-400);
      recordCreditAttempt(destination, txHash, { lastAttemptAt: Date.now(), lastStatus: 'refused', lastReason: reason, importStartedAt: null, ...creditBackoff(handoff) });
      return { txHash, status: 'refused', reason };
    }
  }
  // The credit is signed and committed (the CLI removed the package and wrote the destination's
  // recovery sidecar). Finish the private receive and the credited head's exit kit through the
  // one recovery path that already does exactly this from the sidecar, then drop the handoff.
  // A package that is gone WITHOUT that sidecar naming this transfer was not applied (it was
  // removed by hand or lost): say so and keep the handoff, never report it imported.
  let appliedTx = null;
  try { appliedTx = readJson(wc(destination, 'incoming_inter_transfer_recovery.json')).descriptor.txHash; }
  catch (e) { /* no sidecar */ }
  if (!entry.packaged && String(appliedTx).toLowerCase() !== txHash.toLowerCase() && !handoff.importStartedAt) {
    recordCreditAttempt(destination, txHash, { lastAttemptAt: Date.now(), lastStatus: 'package_missing' });
    return { txHash, status: 'package_missing', reason: 'the pending-credit package is gone and the destination did not apply it; re-deliver the package' };
  }
  await flushPublishedHead(destination);
  require('./live-replica').replicate(destination, 'inter-channel credit');
  fs.rmSync(pendingCreditHandoffPath(destination, txHash), { force: true });
  return { txHash, status: 'imported', sourceChannelId: handoff.sourceChannelId };
}

// Phase 2 for every pending credit of `destination`, oldest first. The caller MUST hold the
// destination's lock. Never waits for L1: a credit whose source block is not posted is reported
// `awaiting_post` and left for the next call; a credit the destination's signer refuses is
// reported `refused`, kept, and does not hold the ones behind it. Throws only when the
// destination itself cannot proceed (its own flush / live receive fails).
async function completePendingInterCredits(destination, { sweep = false } = {}) {
  const results = [];
  const sweepState = sweep ? { postedBlock: postedBlockReader(destination) } : null;
  for (const entry of pendingInterCredits(destination)) {
    results.push(await completePendingInterCredit(destination, entry, sweepState));
  }
  return results;
}

async function flushLastProducerBlock(ch, lockedDestination) {
  const debitPath = wc(ch, 'inter_debit_payload.json');
  const descriptorPath = wc(ch, 'inter_descriptor.json');
  const resultPath = wc(ch, 'inter_transfer.json');
  if (!(fs.existsSync(debitPath) && fs.existsSync(descriptorPath) && fs.existsSync(resultPath))) {
    return null;
  }
  const debitPayload = readJson(debitPath);
  const descriptor = readJson(descriptorPath);
  const result = readJson(resultPath);
  const signedState = result.aHead || result.sourceHead || result;
  const destination = Number(descriptor.destinationChannelId);
  // A result written by a build before 2026-12-18 carries both signed destination states (the
  // destination was signed in the same command): finishing its receive is the only safe thing.
  const legacyAtomic = Boolean(result.bFundImportState && result.bSnapshot);
  if (!Number.isSafeInteger(destination) || (!legacyAtomic && !result.pendingCredit)) {
    throw new Error('signed inter-channel result is missing its destination binding (pending credit package)');
  }
  let operation = null;
  try { operation = readJson(wc(ch, 'inter_operation.json')); } catch (e) { /* pre-journal artifact */ }
  const producerRequestId = operation && operation.producerRequestId
    ? operation.producerRequestId
    : producer.stableRequestId('inter', { ch, debitPayload, transferDescriptor: descriptor });
  const blockReceipt = await producer.postInterChannel(
    signedState, debitPayload, descriptor, producerRequestId,
  );
  if (!legacyAtomic) {
    // Source side only. The destination imports later, under its own lock, once the block is
    // posted (`completePendingInterCredits`).
    const liveReceipt = await producer.liveSettleInterChannel(
      ch, blockReceipt, signedState, debitPayload, descriptor,
    );
    acknowledgePreparedExitKit(ch, signedState);
    await installHeadExitKit(ch);
    require('./wallet-l1').publishLater(ch, 'inter-channel debit');
    writePendingCreditHandoff(ch, destination, descriptor, producerRequestId, blockReceipt);
    replicatePendingCredit(destination);
    require('./live-replica').replicate(ch, 'inter-channel debit');
    return { blockReceipt, liveReceipt, destinationHeadReceipt: null, destinationLiveReceipt: null };
  }
  let destinationHeadReceipt = null;
  if (result.bFundImportState && result.bBundleApplyState) {
    destinationHeadReceipt = await producer.syncOffchainHeads([
      result.bFundImportState,
      result.bBundleApplyState,
    ]);
  }
  const liveReceipt = await producer.liveSettleInterChannel(
    ch,
    blockReceipt,
    signedState,
    debitPayload,
    descriptor,
  );
  acknowledgePreparedExitKit(ch, signedState);
  // The prepared debit kit was proved for the UNSIGNED successor; once the debit head is settled
  // the CLI must hold the kit for the SIGNED head (the archive it re-verifies before it can sign
  // anything else, or accept a later credit as a destination). Archive the live service's kit for
  // the current source head, exactly as the destination does below.
  await installHeadExitKit(ch);
  // The block producer posts the debit block now, so the debit head's backing finalizes and a
  // close can use it (G16). No signature waits for this.
  require('./wallet-l1').publishLater(ch, 'inter-channel debit');
  // The destination side is touched ONLY under the destination's lock. A previous transfer to a
  // THIRD channel D is not replayed here (the caller holds A and B, not D): D finishes its own
  // credit from its recovery sidecar the next time D itself is flushed (`recoverIncomingHead`).
  if (lockedDestination !== destination) {
    require('./live-replica').replicate(ch, 'inter-channel debit');
    return { blockReceipt, destinationHeadReceipt, liveReceipt, destinationLiveReceipt: null };
  }
  const sourceArtifact = await producer.liveSendArtifact(ch, producerRequestId);
  const destinationLiveReceipt = await producer.liveReceiveInterChannel(destination, {
    producerReceipt: blockReceipt,
    debitPayload,
    descriptor,
    sourceArtifact,
    fundImportState: result.bFundImportState,
    destinationSnapshot: result.bSnapshot,
  });
  // The credited head was signed kit-pending; archive its exit kit into B's CLI state.
  await installHeadExitKit(destination);
  archiveVerifiedDestinationRecovery(ch, destination, result, debitPayload, descriptor, producerRequestId);
  // Both private base states moved: every cluster host keeps a standby copy of each.
  require('./live-replica').replicate(ch, 'inter-channel debit');
  require('./live-replica').replicate(destination, 'inter-channel credit');
  return { blockReceipt, destinationHeadReceipt, liveReceipt, destinationLiveReceipt };
}

// The moved BASE token rides INSIDE the signed descriptor (interChannelTx.tokenIndex); an optional
// top-level `tokenIndex` is a client-intent cross-check only. Returns { status, body } so the HTTP
// caller can map it; throws on internal failure. The caller MUST hold locks on ch AND destination.
//
// Returns as soon as the source debit is durable and its block is admitted (phase 1). The body's
// `credit.status` is `pending`: the destination imports later (`completePendingInterCredits`).
// `hooks.onSourceBlockPublished(destination)`, when given, is called (not awaited, outside every
// lock) once the publication of the source block has run, so the caller can try phase 2 at once
// under the destination's lock instead of waiting for its next sweep.
async function interChannelSend(ch, { debitPayload, transferDescriptor, tokenIndex }, hooks = {}) {
  if (!debitPayload || !transferDescriptor) {
    return { status: 400, body: { error: 'needs { debitPayload, transferDescriptor, tokenIndex? }' } };
  }
  const destination = Number(transferDescriptor.destinationChannelId);
  if (!Number.isSafeInteger(destination) || destination < 0 || destination > 0xffffffff || destination === ch) {
    return { status: 400, body: { error: 'inter-channel destination must be a different valid channel' } };
  }
  // H5-01: every later path (journal, package, handoff) is named by this hash in its canonical
  // spelling; the CLI also accepts it without `0x`, so refuse any other spelling before signing.
  if (typeof transferDescriptor.txHash !== 'string' || !TX_HASH.test(transferDescriptor.txHash)) {
    return { status: 400, body: { error: 'transferDescriptor.txHash must be 0x + 64 hex chars' } };
  }
  const descTok = transferDescriptor.interChannelTx && transferDescriptor.interChannelTx.tokenIndex;
  if (tokenIndex !== undefined && tokenIndex !== null && String(tokenIndex) !== String(descTok)) {
    return { status: 400, body: { error: `tokenIndex mismatch: body says ${tokenIndex}, signed descriptor says ${descTok}` } };
  }
  const producerRequestId = producer.stableRequestId('inter', { ch, debitPayload, transferDescriptor });
  let operation = null;
  try { operation = readJson(wc(ch, 'inter_operation.json')); } catch (e) { /* first request */ }

  // Completed HTTP retries are content-addressed and return the already-settled response. An
  // in-flight operation may likewise be resumed only by the identical request; otherwise a caller
  // could overwrite the sole recovery inputs after the channel signature was committed.
  if (operation && operation.producerRequestId === producerRequestId && operation.status === 'completed') {
    if (!fs.existsSync(wc(destination, 'incoming_inter_transfer_recovery.json'))
        && fs.existsSync(wc(ch, 'inter_transfer.json'))
        && matchingDestinationRecovery(destination, readJson(wc(ch, 'inter_transfer.json')))) {
      await flushLastProducerBlock(ch, destination);
    }
    return { status: 200, body: withCreditStatus(operation.response, destination) };
  }
  if (operation && operation.status === 'prepared' && operation.producerRequestId !== producerRequestId) {
    return { status: 409, body: { error: 'a different inter-channel transition is signed or pending recovery' } };
  }
  if (operation && operation.status === 'prepared' && operation.producerRequestId === producerRequestId
      && !fs.existsSync(wc(ch, 'inter_transfer.json'))) {
    // The signing command may have died after committing its two-channel PREPARED journal but
    // before this route saw the result (e.g. the INTMAX_TEST_FAIL_INTER_TRANSFER_AFTER_SOURCE
    // failpoint, a kill -9). The CLI roll-forward is idempotent and re-creates the exact
    // `inter_transfer.json` (+ B's incoming copy) from the journal, so the daemon phases below can
    // resume without re-signing. If nothing was journaled it is a no-op and we sign afresh.
    cli(ch, ['recover-inter-transfers']);
  }
  if (operation
      && operation.status === 'prepared'
      && operation.producerRequestId === producerRequestId
      && fs.existsSync(wc(ch, 'inter_transfer.json'))) {
    const recovered = await flushLastProducerBlock(ch, destination);
    const recoveredResult = readJson(wc(ch, 'inter_transfer.json'));
    const response = {
      sourceHead: recoveredResult.aHead || recoveredResult.sourceHead || recoveredResult,
      destSnapshot: recoveredResult.bSnapshot || recoveredResult.destSnapshot || null,
      ...(recoveredResult.pendingCredit
        ? { credit: creditSummary(destination, transferDescriptor.txHash, recovered.blockReceipt) }
        : {}),
      ...recovered,
    };
    writeJson(wc(ch, 'inter_operation.json'), {
      ...operation, status: 'completed', completedAt: Date.now(), response,
    });
    notifySourceBlockPublished(ch, destination, hooks);
    return { status: 200, body: withCreditStatus(response, destination) };
  }
  // Crash recovery: `cosign-inter-transfer` commits the N-of-N channel head before this route can
  // durably admit its producer block. The three artifacts are retained, so every later mutation
  // first idempotently flushes that exact signed head. A structurally rejected pending block stops
  // the channel here instead of letting its state outrun the base chain.
  if (!operation || operation.status !== 'prepared') {
    // H5-02: only a NEW debit is subject to admission (a retry or a resume of a signed one never
    // is). The caller's hook answers { status, body } to refuse it before anything is proposed.
    const refusal = hooks && typeof hooks.admitNewTransfer === 'function' ? await hooks.admitNewTransfer(ch) : null;
    if (refusal) return refusal;
    await flushLastProducerBlock(ch, destination);
    await flushPublishedHead(ch);
    fs.rmSync(wc(ch, 'inter_transfer.json'), { force: true });
    writeJson(wc(ch, 'inter_debit_payload.json'), debitPayload);
    writeJson(wc(ch, 'inter_descriptor.json'), transferDescriptor);
    operation = { producerRequestId, status: 'prepared', createdAt: Date.now() };
    writeJson(wc(ch, 'inter_operation.json'), operation);
  }
  // Both channel locks are held. Roll B's pending native deposit/state WAL and backing/head
  // publication forward before A's signing command reads that sibling wallet from disk — unless
  // THIS transfer's pre-sign exit kit is already staged (a retry after the signing command died):
  // the staged block freezes every other producer mutation, and B's head cannot have moved since
  // the kit was proved against it, so the flush would only collide with the freeze.
  let exitKitOperation = null;
  try { exitKitOperation = readJson(wc(ch, EXIT_KIT_OPERATION_FILE)); } catch (e) { /* none */ }
  const exitKitInFlight = exitKitOperation && exitKitOperation.status !== 'complete';
  if (!exitKitInFlight) await flushPublishedHead(destination);
  // Read under the same lock that encloses signing + producer admission + live settlement, so a
  // second request cannot observe/reuse this cursor before the first advances.
  const liveNonceEnv = await producer.authoritativeBaseNonceEnv(ch);
  // Signer-independent exit: the source debit's exit kit is proved against the staged producer
  // block before any A-side signature. B signs nothing here: the command only validates B's
  // credit and writes the pending-credit package into B's directory.
  try {
    await cliWithPreparedExitKit(
      ch,
      ['cosign-inter-transfer', 'inter_debit_payload.json', 'inter_descriptor.json', 'inter_transfer.json',
        `--producer-request-id=${producerRequestId}`],
      liveNonceEnv,
      { requestId: producerRequestId },
    );
  } catch (e) {
    // The signing command failed. If the source leg did NOT commit (no CLI roll-forward journal for
    // this tx and no signed result), nothing is pending: a deterministic refusal (stale head, bad
    // proof, insufficient balance) must not leave the channel in `prepared` forever — that made
    // every later transfer from it a 409 and re-ran the same failing command on each sweep — nor
    // leave the staged exit-kit block freezing every producer mutation on every channel. Only a
    // commit that did happen (journal present) stays pending for `resumePendingInterTransfer`.
    if (!sourceLegCommitted(ch, transferDescriptor)) {
      await abandonUncommittedTransfer(ch, producerRequestId, e);
      throw Object.assign(e, { status: Number.isInteger(e.status) && e.status >= 400 && e.status <= 599 ? e.status : 409 });
    }
    throw e;
  }
  const result = readJson(wc(ch, 'inter_transfer.json'));
  const sourceHead = result.aHead || result.sourceHead || result;
  if (!result.pendingCredit) {
    throw new Error('cosign-inter-transfer omitted the pending credit package for the destination');
  }
  const blockReceipt = await producer.postInterChannel(
    sourceHead, debitPayload, transferDescriptor, producerRequestId,
  );
  // The authoritative nonce above can only come from the resident base-state service, so its
  // matching settle is mandatory: skipping would commit the channel debit while leaving that
  // authority at the old nonce, recreating the next-send strand this route prevents.
  const liveReceipt = await producer.liveSettleInterChannel(
    ch, blockReceipt, sourceHead, debitPayload, transferDescriptor,
  );
  acknowledgePreparedExitKit(ch, sourceHead);
  // Replace the promoted prepared kit (proved for the unsigned successor) with the live service's
  // kit for the now fully signed debit head — see flushLastProducerBlock.
  await installHeadExitKit(ch);
  // The block producer posts the debit block now. No SOURCE signature waits for this; the
  // DESTINATION's import does (its signer reads the post on L1 before it signs, phase 2).
  const published = require('./wallet-l1').publishLater(ch, 'inter-channel debit');
  // Hand the destination what it needs to finish alone: from here on the source channel is done
  // and free to send again, and the credit is resumable from the destination's directory.
  writePendingCreditHandoff(ch, destination, transferDescriptor, producerRequestId, blockReceipt);
  replicatePendingCredit(destination);
  const response = {
    sourceHead,
    // No destination state exists at send time any more (kept as an explicit null for clients
    // that read the field).
    destSnapshot: null,
    credit: creditSummary(destination, transferDescriptor.txHash, blockReceipt),
    blockReceipt,
    destinationHeadReceipt: null,
    liveReceipt,
    destinationLiveReceipt: null,
  };
  writeJson(wc(ch, 'inter_operation.json'), {
    ...operation, status: 'completed', completedAt: Date.now(), response,
  });
  // The source's private base state moved: every cluster host keeps a standby copy.
  require('./live-replica').replicate(ch, 'inter-channel debit');
  notifySourceBlockPublished(ch, destination, hooks, published);
  return { status: 200, body: response };
}

// What a client is told about the credit of a transfer. `pending` until the destination has
// imported it (package gone AND its live receive finished), then `imported`.
function creditSummary(destination, txHash, blockReceipt) {
  let pending = true;
  try {
    pending = fs.existsSync(pendingCreditPackagePath(destination, txHash))
      || fs.existsSync(pendingCreditHandoffPath(destination, txHash));
  } catch (e) { /* no tx hash in a legacy descriptor: report pending */ }
  return {
    status: pending ? 'pending' : 'imported',
    destinationChannelId: destination,
    txHash: txHash || null,
    sourceBlockNumber: blockReceipt && Number.isSafeInteger(blockReceipt.blockNumber) ? blockReceipt.blockNumber : null,
    rule: 'the destination imports the credit after the source block is posted on L1',
  };
}

// A stored response says `pending` as of the send; an identical retry reports the current state.
function withCreditStatus(response, destination) {
  if (!response || !response.credit) return response;
  return { ...response, credit: creditSummary(destination, response.credit.txHash, response.blockReceipt) };
}

// Tell the caller when the source block's publication has run, so it can attempt phase 2 under
// the destination's lock. Never awaited by the send and never allowed to fail it.
function notifySourceBlockPublished(ch, destination, hooks, published) {
  if (!hooks || typeof hooks.onSourceBlockPublished !== 'function') return;
  // A publication still running is awaited; otherwise it has already run (or failed) and the
  // destination's own L1 read decides.
  const running = published || require('./wallet-l1').publishPending(ch);
  Promise.resolve(running)
    .then(() => hooks.onSourceBlockPublished(destination))
    .catch((e) => console.error(`[inter] channel ${destination}: import after the post of channel ${ch}'s block failed (the sweep retries): ${String(e && (e.stderr || e.message) || e).slice(0, 300)}`));
}

// True once `cosign-inter-transfer` has committed the source leg: it writes its roll-forward
// journal `<work>/.inter-transfer-journal/<txHash>.debit.json` before anything durable changes,
// and the signed result once the leg is applied. (`<txHash>.json` is the two-channel journal of
// a build before 2026-12-18.)
function sourceLegCommitted(ch, transferDescriptor) {
  if (fs.existsSync(wc(ch, 'inter_transfer.json'))) return true;
  const txHash = transferDescriptor && transferDescriptor.txHash;
  if (typeof txHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(txHash)) return false;
  const journals = path.join(path.dirname(wc(ch, 'inter_operation.json')), '..', '.inter-transfer-journal');
  const stem = txHash.slice(2).toLowerCase();
  return fs.existsSync(path.join(journals, `${stem}.debit.json`)) || fs.existsSync(path.join(journals, `${stem}.json`));
}

// Drop a transfer whose signing was refused before the source committed: release the producer's
// staged exit-kit block (it freezes every other mutation until committed or abandoned), clear the
// pre-sign operation and the pending request journal. Best effort on the daemon call — a daemon
// that is down leaves the staged block, which `livePrepareExitKit`'s own failure path or the next
// identical retry resolves.
async function abandonUncommittedTransfer(ch, producerRequestId, cause) {
  try { await producer.liveAbandonPreparedExitKit(ch, debitRequestId(producerRequestId)); }
  catch (e) { console.error(`[inter] channel ${ch}: abandon staged exit kit ${producerRequestId}: ${String(e.message || e).slice(0, 200)}`); }
  for (const f of ['inter_operation.json', EXIT_KIT_OPERATION_FILE, 'exit_kit_proposal.json', 'prepared_exit_kit.json']) {
    fs.rmSync(wc(ch, f), { force: true });
  }
  console.error(`[inter] channel ${ch}: transfer ${producerRequestId} refused before the source committed, nothing pending: ${String(cause.message || cause).split('\n').find((l) => /^error:/.test(l)) || String(cause.message || cause).slice(0, 200)}`);
}

// A PREPARED operation whose client went away — the browser closed after the debit was signed,
// or the host crashed between the source's daemon phases — is resumable WITHOUT THE SENDER
// (the credit's own resumption is `completePendingInterCredits`, keyed on the destination): the exact request is retained in
// `inter_debit_payload.json` / `inter_descriptor.json` / `inter_operation.json`, and
// `interChannelSend` keys its idempotent resume on that request id. The sender never has to
// come back, and a new sender on the same source channel is not blocked forever behind it.
function pendingInterTransfer(ch) {
  let operation = null;
  try { operation = readJson(wc(ch, 'inter_operation.json')); } catch (e) { return null; }
  if (!operation || operation.status !== 'prepared') return null;
  const debitPath = wc(ch, 'inter_debit_payload.json');
  const descriptorPath = wc(ch, 'inter_descriptor.json');
  if (!fs.existsSync(debitPath) || !fs.existsSync(descriptorPath)) return null;
  const debitPayload = readJson(debitPath);
  const transferDescriptor = readJson(descriptorPath);
  const destination = Number(transferDescriptor && transferDescriptor.destinationChannelId);
  return {
    operation, debitPayload, transferDescriptor, destination,
    signed: fs.existsSync(wc(ch, 'inter_transfer.json')),
    producerRequestId: operation.producerRequestId,
    createdAt: operation.createdAt,
  };
}

// Resume the pending transfer of `ch` with its retained request. The caller MUST hold the locks
// of `ch` and of the pending destination (see `pendingInterTransfer(ch).destination`). Returns
// null when nothing is pending, otherwise `interChannelSend`'s { status, body }.
async function resumePendingInterTransfer(ch, hooks) {
  const pending = pendingInterTransfer(ch);
  if (!pending) return null;
  return interChannelSend(ch, {
    debitPayload: pending.debitPayload,
    transferDescriptor: pending.transferDescriptor,
  }, hooks);
}

module.exports = {
  interChannelSend, flushLastProducerBlock, matchingDestinationRecovery,
  pendingInterTransfer, resumePendingInterTransfer,
  pendingInterCredits, completePendingInterCredits, PENDING_CREDIT_DIR,
};
