'use strict';
// The wallet relay's L1 settlement step: publishing the producer's validity history to the rollup.
// On the devnet the CLI mines Anvil blocks to reach
// finality; on a public chain every L1 step waits for the RPC's finalized head (minutes per
// transaction), so commands run asynchronously and never stall the relay.
const fs = require('fs'), path = require('path');
const { isDeepStrictEqual } = require('util');
const cli = require('./cli'), producer = require('./block-producer');
const { exportedConfig: deploymentConfig } = require('./validity-deployment');
let queue = Promise.resolve();
const devnet = () => cli.chainId() === cli.DEVNET_CHAIN_ID;
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
// The daemon accepts an L1 finalization receipt only once the RPC's finalized head covers it.
const NOT_YET_FINAL = /not covered by the (initial|final) durable head|retry against one stable finalized block/;
const FINALITY_POLL_MS = Number(process.env.WALLET_L1_FINALITY_POLL_MS || 30_000);
const FINALITY_WAIT_MS = Number(process.env.WALLET_L1_FINALITY_WAIT_MS || 3 * 3600_000);
const contractsDir = () => process.env.CONTRACTS_DIR || path.join(cli.REPO, 'contracts');
// Where the CLI keeps its L1 publication journals: proof-da-output/ beside the contracts directory.
const proofDaDir = () => path.join(path.dirname(path.resolve(contractsDir())), 'proof-da-output');

function configure(rollup) {
  const code = cli.sh('cast', ['code', rollup, '--rpc-url', cli.RPC]).trim();
  if (!/^0x[0-9a-f]+$/i.test(code) || code.length <= 2) throw new Error('wallet rollup has no runtime code');
  const config = { snapshot: path.join(cli.WORK, 'producer', 'validity.snapshot'), prover: cli.l1SignerAddress(),
    rpc: cli.RPC, rollup, validityConfig: deploymentConfig(), codeHash: cli.sh('cast', ['keccak', code]).trim() };
  const pins = cli.readJson(config.validityConfig).pinnedVerifier;
  const view = (address, sig) => cli.sh('cast', ['call', address, sig, '--rpc-url', cli.RPC]).trim();
  const adapter = view(rollup, 'validityMleVerifier()(address)');
  const core = view(adapter, 'core()(address)');
  for (const name of ['verificationConfigDigest', 'circuitConfigDigest', 'whirParametersDigest']) {
    if (view(core, name + '()(bytes32)').toLowerCase() !== String(pins[name]).toLowerCase()) {
      throw new Error('deployed validity verifier does not match the resident producer: ' + name);
    }
  }
  config.validityConfigDigest = pins.verificationConfigDigest;
  const file = path.join(cli.WORK, 'producer', 'wallet-l1.json');
  if (fs.existsSync(file)) {
    const saved = cli.readJson(file);
    for (const key of Object.keys(config).filter(k => k !== 'validityConfig')) {
      if (saved[key] !== config[key]) throw new Error('wallet L1 deployment changed: ' + key);
    }
  }
  cli.writeJson(file, config);
  producer.configureLocalValidity({ ...config, chainId: cli.chainId() });
  // Anvil's `finalized` tag lags; keep the daemon's actual finalized read-back, advance empty blocks.
  if (devnet()) cli.sh('cast', ['rpc', 'anvil_mine', '0x40', '--rpc-url', cli.RPC]);
  // A candidate a close freeze withheld before a restart is still withheld: watch it again.
  resumeWithheld();
}

// Acknowledge only a finalized L1 finalization; off the devnet the finalized head trails the
// transaction by minutes, so wait for it rather than fail.
async function acknowledge(candidateId, transactionHash) {
  const deadline = Date.now() + FINALITY_WAIT_MS;
  for (;;) {
    try {
      return await producer.acknowledgeValidity('wallet-ack:' + candidateId, candidateId, transactionHash);
    } catch (e) {
      if (devnet() || !NOT_YET_FINAL.test(String((e && e.message) || e)) || Date.now() > deadline) throw e;
      await sleep(FINALITY_POLL_MS);
    }
  }
}

// Each post tops the operator's prepaid posting bond up as it needs; the finalization releases
// every post up to the finalized one, and the bond stays in the rollup for the next posts.
// `prove: false` only publishes a candidate already proven (a burn payout proves its own, anchored
// at the head the candidate ends at), and never proves a new one past it.
function publish(ch, { prove = true } = {}) {
  const run = queue.then(() => publishCandidateRetrying(ch, prove));
  queue = run.catch(() => {});
  return run;
}

// Every validity command first re-binds the producer to one finalized L1 block; a read that
// straddles an advance of the RPC's finalized head is refused as transient (STABLE_HEAD_RETRY in
// src/validity_prover_service.rs). Nothing else retries a failed publish of a head that is
// already signed, so retry it here: each step below is idempotent (the candidate, its pinned
// publication manifest and the acknowledgement request id are all reused).
const STABLE_HEAD = /retry against one stable finalized block/;
const STABLE_HEAD_RETRIES = Number(process.env.WALLET_L1_STABLE_HEAD_RETRIES || 12);
const STABLE_HEAD_RETRY_MS = Number(process.env.WALLET_L1_STABLE_HEAD_RETRY_MS || 5000);
// A load-balanced RPC (publicnode) answers a state read at the head from a backend that has not
// imported it yet: forge's fork read in publish-wallet-validity fails "block not found" (rehearsed
// with rpc-limits-proxy's RPC_LAGGING_BLOCK_RATE, rh-bnf 2026-11-25: channel 8's publish failed
// so, and only the next client retry of a refused send published it). Same idempotent re-run,
// after a pause that lets the head age past the lagging backends.
const LAGGING_BACKEND = /block not found/;
const LAGGING_BACKEND_RETRY_MS = Number(process.env.WALLET_L1_LAGGING_BACKEND_RETRY_MS || 15000);
async function publishCandidateRetrying(ch, prove) {
  for (let attempt = 1; ; attempt++) {
    try { return await publishCandidate(ch, prove); }
    catch (e) {
      const text = [e && e.message, e && e.stdout, e && e.stderr].filter(Boolean).map(String).join('\n');
      const stableHead = STABLE_HEAD.test(text), lagging = !stableHead && LAGGING_BACKEND.test(text);
      if ((!stableHead && !lagging) || attempt >= STABLE_HEAD_RETRIES) throw e;
      console.error(lagging
        ? `[wallet-l1] channel ${ch}: the RPC answered from a backend behind the head (block not found); publishing again (${attempt}/${STABLE_HEAD_RETRIES})`
        : `[wallet-l1] channel ${ch}: the L1 finalized head moved during a read-back; publishing again (${attempt}/${STABLE_HEAD_RETRIES})`);
      await sleep(lagging ? LAGGING_BACKEND_RETRY_MS : STABLE_HEAD_RETRY_MS);
    }
  }
}

// The rollup's one close materializer, read from any sibling channel's settlement record on the
// same rollup (the materializer is shared by every manager of a rollup). Null when no channel of
// this relay has a settlement stack yet: then no channel can be frozen, and there is nothing to check.
function materializerOf(ch) {
  const rollup = cli.rollupOf(ch).toLowerCase();
  for (const other of cli.CHANNELS || []) {
    const file = cli.wc(other, 'settlement.json');
    if (!fs.existsSync(file)) continue;
    const settlement = cli.readJson(file);
    if (String(settlement.rollup || '').toLowerCase() !== rollup) continue;
    const materializer = settlement.close_funding_materializer || settlement.closeFundingMaterializer;
    if (/^0x[0-9a-f]{40}$/i.test(String(materializer))) return String(materializer);
  }
  return null;
}

const ZERO_ADDRESS = /^0x0{40}$/i, ZERO_WORD = /^0x0{64}$/i;
const view = (address, sig, arg) => cli.sh('cast', ['call', address, sig, String(arg), '--rpc-url', cli.RPC]).trim().split(/\s+/)[0];

// Which sub-blocks of a candidate L1 refuses NOW (hunt-2 T1-1, off-chain half).
//
// `IntmaxRollup._postBlock` calls the materializer's `recordPost` for every sub-block and bubbles
// its revert. Two refusals exist:
//   * `ChannelAlreadyExited`: the channel's close has materialized. Permanent.
//   * `ChannelExitAlreadyFrozen`: the channel is frozen AND L1 does not take its posts. On a
//     materializer with the hunt-2 rule that is only a freeze older than its post window
//     (`frozenPostDeadline`); on a materializer deployed before it, every freeze.
// A freeze by itself is therefore NOT a reason to hold a block back: before hunt-2 this function
// reported every frozen channel and the publish step refused the whole candidate, so one
// participant of ANY channel could keep every other channel's blocks off L1 by freezing (zero
// publish attempts for as long as the freeze lasted; node/test/wallet-l1-sibling-freeze.test.js).
// The relay does not re-implement the L1 rule: for a frozen channel it asks L1 itself, with an
// `eth_call` of `recordPost(channel, block)` sent as the rollup (the only caller the materializer
// accepts). L1 accepts => the block is posted like any other. L1 reverts => the block is reported
// here and withheld, exactly as before, so the relay never sends a transaction that must revert.
// An RPC failure of the probe is thrown, never read as either answer.
const RECORD_POST_REFUSAL = /ChannelExitAlreadyFrozen|ChannelAlreadyExited|0x13d6fe1a|0x93914da9|execution reverted|revert/i;
function frozenPostAccepted(materializer, rollup, channelId, block) {
  try {
    cli.sh('cast', ['call', materializer, 'recordPost(uint32,uint64)', String(channelId), String(block), '--from', rollup, '--rpc-url', cli.RPC], { stdio: 'pipe' });
    return true;
  } catch (e) {
    const text = [e && e.message, e && e.stdout, e && e.stderr].filter(Boolean).map(String).join('\n');
    if (RECORD_POST_REFUSAL.test(text)) return false;
    throw e;
  }
}

// Every channel of the candidate whose sub-block L1 refuses now, with the span blocks it owns:
// `state: 'exited'` (permanent) or `state: 'frozen'` (refused until the freeze lifts). A frozen
// channel whose post L1 accepts is not listed.
function frozenChannelsInCandidate(ch, posting) {
  const materializer = materializerOf(ch);
  if (!materializer) return [];
  const rollup = cli.rollupOf(ch);
  const blocksByChannel = new Map();
  const first = Number(posting.receipt.initialBlockNumber || 0) + 1;
  // A sub-block L1 already holds is never posted again, so no `recordPost` can refuse it: a
  // candidate that reached L1 before its channel exited, but whose acknowledgement was lost (the
  // publisher stopped between the L1 transactions and the acknowledge), only has to be finished.
  // Refusing it here halted the block producer for every channel (rehearsal 2026-12-20).
  const posted = Number(cli.sh('cast', ['call', rollup, 'blockNumber()(uint64)', '--rpc-url', cli.RPC]).trim().split(/\s+/)[0]);
  if (!Number.isSafeInteger(posted)) throw new Error('rollup blockNumber() is unreadable');
  posting.subBlocks.forEach((sub, index) => {
    if (first + index <= posted) return;
    const id = Number(sub.channelId);
    // Channel id 0 is the keyless deposit / registration block: `recordPost` ignores it.
    if (id === 0) return;
    if (!blocksByChannel.has(id)) blocksByChannel.set(id, []);
    blocksByChannel.get(id).push(first + index);
  });
  const stuck = [];
  for (const [channelId, blocks] of blocksByChannel) {
    if (ZERO_ADDRESS.test(view(materializer, 'managerOfChannel(uint32)(address)', channelId))) continue;
    const exited = view(materializer, 'materializedChannelExit(uint32)(bytes32)', channelId);
    const frozen = view(materializer, 'frozenGeneration(uint32)(uint64)', channelId);
    if (!ZERO_WORD.test(exited)) stuck.push({ channelId, blocks, state: 'exited', revert: 'ChannelAlreadyExited', materializedChannelExit: exited });
    else if (frozen !== '0' && !frozenPostAccepted(materializer, rollup, channelId, blocks[0])) {
      stuck.push({ channelId, blocks, state: 'frozen', revert: 'ChannelExitAlreadyFrozen', frozenGeneration: frozen });
    }
  }
  return stuck;
}

function refuseFrozenChannels(ch, posting) {
  const stuck = frozenChannelsInCandidate(ch, posting);
  if (stuck.length === 0) return;
  const detail = stuck.map(s => `channel ${s.channelId} is ${s.state} on L1 (${s.revert}; blocks ${s.blocks.join(',')})`).join('; ');
  const recoverable = stuck.every(s => s.state === 'frozen');
  const error = new Error(
    `validity candidate ${posting.receipt.candidateId} cannot post now: ${detail}. IntmaxRollup reverts ` +
    'the whole batch on the first such sub-block, and the producer journal cannot drop a committed block. ' +
    (recoverable
      ? 'L1 refuses posts of this frozen channel (its post window is over, or the materializer predates the window): ' +
        'a holder of a newer signed head must cancel the pending close (cancelClose unfreezes the channel and opens ' +
        'the thaw window, closeThawUntil); this relay watches the freeze and republishes this exact candidate by ' +
        'itself as soon as it lifts.'
      : 'The channel has exited: this candidate, and every block journaled behind it, is permanently unpostable. ' +
        'The block producer is halted at this candidate and nothing in the tree can drop the block ' +
        '(a drop must re-anchor every later exit kit; see doc/architecture-audit/detail2.md §K.1 and the hunt-2 ' +
        'PRODUCER report). The producer admits no further block of an exited channel (api/lib/producer-admission.js).'));
  error.code = recoverable ? 'VALIDITY_CANDIDATE_CONTAINS_FROZEN_CHANNEL_BLOCK' : 'VALIDITY_CANDIDATE_CONTAINS_EXITED_CHANNEL_BLOCK';
  error.frozenChannels = stuck;
  if (recoverable) watchWithheld(ch, posting.receipt.candidateId, stuck.map(s => s.channelId));
  throw error;
}

// ── Immunefi #105667: post the withheld block INSIDE the thaw ────────────────────────────────
// `cancelClose` thaws the channel until `closeThawUntil` (CLOSE_THAW_SECS, 6 h): `requestClose`
// reverts `ChannelThawing` before it. That window exists for exactly one thing: the block producer
// posting the block the cancelled freeze withheld, after which the stale head can never be closed
// again. It is a fund-safety assumption of the Manager, so it must not wait for an operator: a
// candidate refused above for a FROZEN channel is remembered, the freeze is watched with three
// cheap views per channel every WALLET_L1_THAW_POLL_MS, and the exact same candidate is published
// the moment no channel in it is frozen any more. The watch survives a relay restart
// (producer/wallet-l1-withheld.json) and ends when the candidate is published or a channel in it
// has exited (then the span is permanently unpostable, as before).
//
// Since hunt-2 this watch only ever holds a candidate whose frozen channel L1 really refuses (see
// `frozenChannelsInCandidate`): a freeze whose posts L1 accepts is published at once. A candidate
// carries at most one channel's signed sub-block (the validity prover ends a candidate at every
// signed block), so a refused channel no longer holds a sibling channel's block that is journaled
// AHEAD of it; blocks journaled BEHIND it still wait, because L1 block numbers are sequential.
const THAW_POLL_MS = Number(process.env.WALLET_L1_THAW_POLL_MS || 15_000);
const THAW_REPUBLISH_RETRY_MS = Number(process.env.WALLET_L1_THAW_REPUBLISH_RETRY_MS || 60_000);
const THAW_REPUBLISH_ATTEMPTS = Number(process.env.WALLET_L1_THAW_REPUBLISH_ATTEMPTS || 5);
const withheld = new Map(); // publishing channel -> { candidateId, channels, since, attempts }
const withheldFile = () => path.join(cli.WORK, 'producer', 'wallet-l1-withheld.json');
function later(ms, fn) {
  const timer = setTimeout(fn, ms);
  if (timer && typeof timer.unref === 'function') timer.unref();
}
function persistWithheld() {
  try {
    cli.writeJson(withheldFile(), [...withheld].map(([ch, w]) => ({ ch, candidateId: w.candidateId, channels: w.channels, since: w.since })));
  } catch (e) { console.error(`[wallet-l1] could not persist the withheld-candidate watch: ${(e && e.message) || e}`); }
}
function resumeWithheld() {
  let saved;
  try { saved = fs.existsSync(withheldFile()) ? cli.readJson(withheldFile()) : []; } catch (e) { return; }
  for (const w of Array.isArray(saved) ? saved : []) {
    if (w && /^0x[0-9a-f]{64}$/i.test(String(w.candidateId)) && Array.isArray(w.channels)) watchWithheld(w.ch, w.candidateId, w.channels);
  }
}
function watchWithheld(ch, candidateId, channelIds) {
  const key = Number(ch);
  const known = withheld.get(key);
  if (known && known.candidateId === candidateId) {
    known.channels = channelIds.map(Number); // the same candidate, possibly another frozen channel
    persistWithheld();
    return;
  }
  const entry = { candidateId, channels: channelIds.map(Number), since: Date.now(), attempts: 0 };
  withheld.set(key, entry);
  persistWithheld();
  console.error(`[wallet-l1] channel ${ch}: candidate ${candidateId} is withheld by the close freeze of channel(s) ` +
    `${entry.channels.join(',')}; checking the freeze every ${THAW_POLL_MS} ms and republishing as soon as a cancelClose lifts it`);
  later(THAW_POLL_MS, () => pollWithheld(key, entry));
}
function forgetWithheld(key, entry) {
  if (withheld.get(key) !== entry) return;
  withheld.delete(key);
  persistWithheld();
}
// The Manager's thaw deadline for a channel, for the log and the retry budget. Null when unknown
// (a Manager deployed before the thaw rule has no such getter).
function closeThawUntil(materializer, channelId) {
  try {
    const manager = view(materializer, 'managerOfChannel(uint32)(address)', channelId);
    if (ZERO_ADDRESS.test(manager)) return null;
    const until = Number(cli.sh('cast', ['call', manager, 'closeThawUntil()(uint64)', '--rpc-url', cli.RPC]).trim().split(/\s+/)[0]);
    return Number.isFinite(until) && until > 0 ? until : null;
  } catch (e) { return null; }
}
function pollWithheld(key, entry) {
  if (withheld.get(key) !== entry) return; // superseded by a newer candidate, or already published
  const materializer = materializerOf(key);
  let frozen, exited;
  try {
    if (!materializer) throw new Error('no close materializer is recorded for this rollup');
    exited = entry.channels.filter(id => !ZERO_WORD.test(view(materializer, 'materializedChannelExit(uint32)(bytes32)', id)));
    // Still refused = still frozen. Whether L1 takes the post is asked again by the publish below.
    frozen = entry.channels.filter(id => view(materializer, 'frozenGeneration(uint32)(uint64)', id) !== '0');
  } catch (e) {
    // An RPC read failed: this is a watch, keep its cadence.
    return later(THAW_POLL_MS, () => pollWithheld(key, entry));
  }
  if (exited.length > 0) {
    forgetWithheld(key, entry);
    console.error(`[wallet-l1] channel ${key}: channel(s) ${exited.join(',')} exited while candidate ${entry.candidateId} was withheld; ` +
      'its span is permanently unpostable (operator decision needed)');
    return;
  }
  if (frozen.length > 0) return later(THAW_POLL_MS, () => pollWithheld(key, entry));
  const thawUntil = entry.channels.map(id => closeThawUntil(materializer, id)).filter(Boolean).sort((a, b) => a - b)[0] || null;
  console.log(`[wallet-l1] channel ${key}: the close freeze of channel(s) ${entry.channels.join(',')} was cancelled` +
    (thawUntil ? ` (no close can be requested before L1 time ${thawUntil})` : '') +
    `; publishing the withheld candidate ${entry.candidateId} now`);
  entry.attempts += 1;
  publish(key).then(() => {
    forgetWithheld(key, entry);
    console.log(`[wallet-l1] channel ${key}: withheld candidate ${entry.candidateId} is posted and finalized; the head before it can no longer be closed`);
  }, (e) => {
    if (withheld.get(key) !== entry) return; // a newer candidate took over the watch
    if (e && e.code === 'VALIDITY_CANDIDATE_CONTAINS_EXITED_CHANNEL_BLOCK') {
      forgetWithheld(key, entry);
      console.error(`[wallet-l1] channel ${key}: a channel of the withheld candidate ${entry.candidateId} exited; ` +
        'its span is permanently unpostable (operator decision needed)');
      return;
    }
    if (e && e.code === 'VALIDITY_CANDIDATE_CONTAINS_FROZEN_CHANNEL_BLOCK') {
      // Frozen again before the post landed (or another channel of the span is frozen): keep watching.
      return later(THAW_POLL_MS, () => pollWithheld(key, entry));
    }
    const text = [e && e.message, e && e.stdout, e && e.stderr].filter(Boolean).map(String).join('\n').trim();
    const insideThaw = thawUntil !== null && Date.now() / 1000 < thawUntil;
    if (!insideThaw && entry.attempts >= THAW_REPUBLISH_ATTEMPTS) {
      forgetWithheld(key, entry);
      console.error(`[wallet-l1] channel ${key}: publishing the withheld candidate ${entry.candidateId} failed ${entry.attempts}x ` +
        `and the thaw window is over; operator action needed: …${text.slice(-700)}`);
      return;
    }
    console.error(`[wallet-l1] channel ${key}: publishing the withheld candidate ${entry.candidateId} failed (attempt ${entry.attempts}); ` +
      `next attempt in ${THAW_REPUBLISH_RETRY_MS} ms` + (insideThaw ? `, thaw window open until L1 time ${thawUntil}` : '') + `: …${text.slice(-700)}`);
    later(THAW_REPUBLISH_RETRY_MS, () => pollWithheld(key, entry));
  });
}
function withheldCandidate(ch) { const w = withheld.get(Number(ch)); return w ? { candidateId: w.candidateId, channels: [...w.channels], since: w.since } : null; }

// One publish = prove, post, finalize and acknowledge candidates until the producer head is the
// L1-finalized cursor. The validity prover ends a candidate at every block that applied a channel
// signature (hunt-2 T1-6: that block's root must be a finalized root, or the debit head's exit kit
// can never be attested), so a head that is several signed blocks ahead takes several candidates.
// `prove: false` publishes the one pending candidate and proves nothing.
const MAX_CANDIDATES_PER_PUBLISH = Number(process.env.WALLET_L1_MAX_CANDIDATES_PER_PUBLISH || 32);
async function publishCandidate(ch, prove) {
    await producer.enableLocalValidity();
    let finalizedBefore = null;
    for (let round = 0; round < MAX_CANDIDATES_PER_PUBLISH; round++) {
      const state = await producer.validityStatus();
      const head = await producer.status();
      const finalized = Number(state.finalizedBlockNumber);
      if (!state.candidate && (!prove || finalized === Number(head.blockNumber))) return;
      // A second round is only for the NEXT span: the cursor must have advanced past the candidate
      // this call just acknowledged. Anything else is left to the next publish.
      if (round > 0 && (state.candidate || !(finalized > finalizedBefore))) return;
      finalizedBefore = finalized;
      if (!state.candidate) {
        await producer.proveValidity(producer.stableRequestId('wallet-validity',
          { generation: head.generation, root: head.extendedStateCommitment, from: finalized }));
      }
      await publishPendingCandidate(ch);
      if (!prove) return;
    }
    console.error(`[wallet-l1] channel ${ch}: ${MAX_CANDIDATES_PER_PUBLISH} candidates published in one request and the producer head is still ahead; the next publish continues`);
}

async function publishPendingCandidate(ch) {
    const posting = await producer.validityPostingArtifact();
    if (!posting || !/^0x[0-9a-f]{64}$/i.test(posting.receipt.candidateId)) throw new Error('validity candidate missing');
    refuseFrozenChannels(ch, posting);
    // MLE conversion is randomized. Once a blob transaction has been signed, reuse the exact
    // immutable proof bytes pinned by the publisher, including after a daemon restart.
    const manifestPath = path.join(proofDaDir(), 'wallet-validity-' + posting.receipt.candidateId, 'candidate.json');
    let finalize;
    if (fs.existsSync(manifestPath)) {
      const pinned = cli.readJson(manifestPath);
      if (!isDeepStrictEqual(pinned.posting, posting) || pinned.rollup.toLowerCase() !== cli.rollupOf(ch).toLowerCase()) {
        throw new Error('saved validity publication differs from the producer candidate');
      }
      finalize = pinned.finalize;
    } else {
      finalize = await producer.validityFinalizeArtifact();
    }
    if (!finalize) throw new Error('validity finalization artifact missing');
    cli.writeJson(cli.wc(ch, 'wallet_validity_posting.json'), posting);
    cli.writeJson(cli.wc(ch, 'wallet_validity_finalize.json'), finalize);
    await cli.cliAsync(ch, ['publish-wallet-validity', cli.RPC, 'wallet_validity_posting.json', 'wallet_validity_finalize.json'], {
      ...(devnet() ? { INTMAX_WALLET_ANVIL_MINE: '1' } : {}),
      WALLET_VALIDITY_CONFIG: cli.readJson(path.join(cli.WORK, 'producer', 'wallet-l1.json')).validityConfig,
    });
    const receipt = cli.readJson(cli.wc(ch, 'wallet_validity_receipt.json'));
    if (receipt.candidateId !== posting.receipt.candidateId) throw new Error('published validity candidate mismatch');
    if (devnet()) cli.sh('cast', ['rpc', 'anvil_mine', '0x40', '--rpc-url', cli.RPC]);
    await acknowledge(receipt.candidateId, receipt.transactionHash);
}

// The block producer's duty after a deposit import, inter-channel debit or burn: such a head's exit
// kit is anchored AFTER a block that is not on L1 yet, so post, prove and finalize the pending
// validity candidate right away instead of waiting for the next burn, and a close can use the
// newest head (G16). No signature waits for it (the 2026-11-09 signing gate was removed on
// 2026-11-25). Serialized by `publish`'s own queue; one in flight per channel; failures are logged
// and the next hook retries.
const configured = () => fs.existsSync(path.join(cli.WORK, 'producer', 'wallet-l1.json'));
const publishing = new Map();
function publishLater(ch, why) {
  const key = Number(ch);
  if (!configured()) {
    console.error(`[wallet-l1] channel ${ch}: no validity publication configured; the head signed by ${why} stays unbackable until the operator publishes`);
    return Promise.resolve(null);
  }
  if (publishing.has(key)) return publishing.get(key);
  console.log(`[wallet-l1] channel ${ch}: publishing the validity candidate after ${why}`);
  const run = publish(ch)
    .catch(e => {
      // The CLI prints its diagnosis LAST, on stdout; stderr starts with its banners. Show the tail.
      const text = [e && e.message, e && e.stdout, e && e.stderr].filter(Boolean).map(String).join('\n').trim();
      console.error(`[wallet-l1] channel ${ch}: publish after ${why} failed (in-channel sends stay refused until it succeeds): …${text.slice(-700)}`);
    })
    .finally(() => publishing.delete(key));
  publishing.set(key, run);
  return run;
}
function publishPending(ch) { return publishing.get(Number(ch)) || null; }

// The publication directories of this host's block producer whose validity proof a destination's
// signer may be shown (`cosign-inter-credit --source-validity=<dir>`): `publish-wallet-validity`
// writes `candidate.json`, `proof.bin` and `vpis.json` there BEFORE it posts. A credit is imported
// once its source block is posted and the signer has verified, off-chain, the proof of every
// posted-but-unfinalized candidate up to it; without the directory it waits for L1 finalization.
// Publication is sequential (one candidate is posted and finalized before the next), so the
// newest few directories cover every unfinalized one; the signer matches a proof to a submission
// by its commitment and ignores the rest. Newest first, absolute paths.
const SOURCE_VALIDITY_DIRS = Math.max(1, Number(process.env.WALLET_L1_SOURCE_VALIDITY_DIRS) || 4);
function sourceValidityDirs() {
  let names = [];
  try { names = fs.readdirSync(proofDaDir()); } catch (e) { return []; }
  return names.filter(name => /^wallet-validity-0x[0-9a-f]{64}$/i.test(name))
    .map(name => path.join(proofDaDir(), name))
    .filter(dir => fs.existsSync(path.join(dir, 'proof.bin')) && fs.existsSync(path.join(dir, 'vpis.json')))
    .map(dir => ({ dir, at: fs.statSync(path.join(dir, 'proof.bin')).mtimeMs }))
    .sort((a, b) => b.at - a.at).slice(0, SOURCE_VALIDITY_DIRS).map(entry => entry.dir);
}

module.exports = { deploymentConfig, configure, publish, publishLater, publishPending, frozenChannelsInCandidate, withheldCandidate, sourceValidityDirs };
