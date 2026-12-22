'use strict';
// Block-producer admission against the CURRENT L1 close state of a channel (hunt-2 T1-1, E6-4).
//
// WHY. `CloseFundingMaterializer.recordPost` journals a post of a FROZEN channel only until its
// `frozenPostDeadline` (freeze time + grace + challenge period) and refuses every post of a channel
// whose close has materialized (`ChannelAlreadyExited`), for good: the close returned the
// channel's funds, so a later debit or burn block of it must never reach L1. L1 block numbers are
// sequential and the producer journal is append-only, so ONE journaled sub-block that L1 refuses
// stops every later block of every channel. Nothing in the tree can drop a committed block
// without re-anchoring every later exit kit (.claude/mythos-audit/hunt2/fix/PRODUCER.md), so the
// block producer must not admit a block that can end up there.
//
// RULE. Read L1 when the block producer is asked to stage or journal a channel sub-block:
//   * `stage` (the exit-kit staging of a proposed debit; no member has signed yet): refuse when
//     the channel is FROZEN or has EXITED. A freeze starts the post window, and the earliest
//     moment a close of that freeze can finalize is the end of that window, so a block staged
//     after the freeze races the close; one staged before it has the whole window (>= 24 h 10 min)
//     to be posted. Refusing here costs no fund: nothing is signed, and the channel's members
//     answer the freeze (replace / cancel the close) before they send again.
//   * `post` (the N-of-N signed block): refuse ONLY when the channel has exited (L1 refuses the
//     block for ever, so journaling it can protect nobody). A frozen channel is NOT refused: the
//     signed head is final for its members and its payee, the block was staged before the freeze,
//     and posting it inside the window is what makes a stale pending close unfinalizable
//     (`CloseBackingNotCurrent`). Fund safety before liveness.
//
// This is a read of current L1 state at admission time. Nothing waits for L1 to change, and no
// signature waits for a post or for finality.
//
// FAILURE OF THE READ. `stage`: fail closed (an L1 read error refuses the staging; retry). `post`:
// fail open (the signed block is journaled), for the fund-safety reason above.
const fs = require('fs');
const cliModule = require('./cli');

const ZERO_ADDRESS = /^0x0{40}$/i, ZERO_WORD = /^0x0{64}$/i;

function view(address, sig, args = []) {
  return cliModule.sh('cast', ['call', address, sig, ...args.map(String), '--rpc-url', cliModule.RPC], { stdio: 'pipe' }).trim().split(/\s+/)[0];
}

// The rollup's close materializer, from the channel's own settlement record (written when its
// settlement stack was deployed). A channel without one cannot be frozen or exited.
function materializerOf(ch) {
  const file = cliModule.wc(ch, 'settlement.json');
  if (!fs.existsSync(file)) return null;
  const settlement = cliModule.readJson(file);
  const materializer = settlement.close_funding_materializer || settlement.closeFundingMaterializer;
  return /^0x[0-9a-f]{40}$/i.test(String(materializer)) ? String(materializer) : null;
}

// The channel's L1 close state as the block producer needs it. `null` when no Manager is bound.
function closeState(ch) {
  const materializer = materializerOf(ch);
  if (!materializer) return null;
  if (ZERO_ADDRESS.test(view(materializer, 'managerOfChannel(uint32)(address)', [ch]))) return null;
  const exited = view(materializer, 'materializedChannelExit(uint32)(bytes32)', [ch]);
  if (!ZERO_WORD.test(exited)) return { exited: true, frozen: true, materializedChannelExit: exited };
  const frozenGeneration = view(materializer, 'frozenGeneration(uint32)(uint64)', [ch]);
  return { exited: false, frozen: frozenGeneration !== '0', frozenGeneration };
}

function refusal(code, message, extra) {
  return Object.assign(new Error(message), { code, status: 409, ...extra });
}

// Throws when the block producer must not `stage` / `post` a sub-block of channel `ch` now.
function assertAdmissible(ch, phase) {
  if (phase !== 'stage' && phase !== 'post') throw new Error('admission phase must be stage or post');
  const channel = Number(ch);
  let state;
  try { state = closeState(channel); }
  catch (error) {
    const text = String((error && (error.stderr || error.message)) || error).trim();
    if (phase === 'post') {
      console.error(`[producer-admission] channel ${channel}: L1 close state unreadable (${text.slice(0, 300)}); the signed block is journaled anyway`);
      return null;
    }
    throw refusal('PRODUCER_ADMISSION_L1_UNREADABLE',
      `channel ${channel}: the L1 close state could not be read, so no new block is staged (nothing was signed; retry): ${text.slice(0, 500)}`);
  }
  if (!state) return null;
  if (state.exited) {
    throw refusal('PRODUCER_ADMISSION_CHANNEL_EXITED',
      `channel ${channel} has exited on L1 (materializedChannelExit ${state.materializedChannelExit}): IntmaxRollup refuses every ` +
      'further post of this channel (ChannelAlreadyExited), so the block producer admits no block for it. ' +
      'A destination channel that already signed the credit of a transfer in this block must not build on it: ' +
      'that credit has no source block and can never be backed; it closes on its head before the credit.', { channelId: channel });
  }
  if (phase === 'stage' && state.frozen) {
    throw refusal('PRODUCER_ADMISSION_CHANNEL_FROZEN',
      `channel ${channel} is frozen on L1 (close-request generation ${state.frozenGeneration}): the block producer stages no ` +
      'new block for it. L1 takes the posts of a frozen channel only until its post window ends, and a block staged now ' +
      'could be journaled and then refused by L1 for good, which would hold every later block of every channel. ' +
      'Nothing was signed. Answer the freeze first (replace the pending close with the newest backed head, or cancel it), ' +
      'then send again.', { channelId: channel });
  }
  return state;
}

// ── The queue must drain inside the post window (hunt-3 H4-06) ─────────────────────────────────
// The rules above read the freeze as it is NOW. A freeze that starts right AFTER a block was
// journaled leaves that block exactly `window = GRACE_BEFORE_PROCESS_SECS + challengePeriod`
// seconds (`frozenPostDeadline`) to reach L1, behind every block journaled before it; L1 block
// numbers are sequential and each candidate is proved, posted and finalized in turn. A block that
// misses the window is refused by L1, and once that close materializes, for good: every later
// block of every channel is then stuck behind it. So, off the devnet:
//   * `stage` (nothing signed): refused (409, retry) while the queue in front of the new block
//     would not drain inside one window: W = (unfinalized producer blocks + 1) * ROUND + MARGIN
//     must be below the channel Manager's window;
//   * `post` (the N-of-N block): not journaled while L1 itself says a post of this channel at
//     `now + W` is refused (`CloseFundingMaterializer.postAdmissibleAt`): frozen, and the queue
//     will not drain before the deadline. The signed block is kept by its caller and retried.
// ROUND = worst-case seconds to prove, post AND finalize one candidate (L1 finality included);
// one candidate per block is the worst case. Keyless deposit blocks are not gated; they count.
// An unreadable L1 at `post` still journals (fund safety, as above) EXCEPT for a channel this
// process last saw frozen: that is a retry.
const ROUND_SECS = Math.max(1, Number(process.env.PRODUCER_ADMISSION_ROUND_SECS) || 1200);
const MARGIN_SECS = Math.max(0, Number(process.env.PRODUCER_ADMISSION_MARGIN_SECS) || 600);
const lastSeenFrozen = new Set();

async function assertQueueDrains(ch, phase, producerStatus, now = () => Math.floor(Date.now() / 1000)) {
  if (phase !== 'stage' && phase !== 'post') throw new Error('admission phase must be stage or post');
  const channel = Number(ch);
  try {
    if (cliModule.chainId() === cliModule.DEVNET_CHAIN_ID) return null;
    const materializer = materializerOf(channel);
    if (!materializer) return null;
    const manager = view(materializer, 'managerOfChannel(uint32)(address)', [channel]);
    if (ZERO_ADDRESS.test(manager)) return null;
    if (view(materializer, 'frozenGeneration(uint32)(uint64)', [channel]) !== '0') lastSeenFrozen.add(channel);
    else lastSeenFrozen.delete(channel);
    const finalized = Number(view(cliModule.rollupOf(channel), 'latestFinalizedBlockNumber()(uint64)'));
    const head = Number((await producerStatus()).blockNumber);
    if (!Number.isSafeInteger(finalized) || !Number.isSafeInteger(head)) throw new Error('the producer head or the finalized height is not a number');
    const backlog = Math.max(0, head - finalized) + 1;
    const drainSecs = backlog * ROUND_SECS + MARGIN_SECS;
    if (phase === 'stage') {
      const window = Number(view(manager, 'GRACE_BEFORE_PROCESS_SECS()(uint64)')) + Number(view(manager, 'challengePeriod()(uint64)'));
      if (!(drainSecs < window)) {
        throw refusal('PRODUCER_ADMISSION_BACKLOG',
          `channel ${channel}: ${backlog - 1} producer blocks are not finalized on L1; a block staged now would need about ${drainSecs} s ` +
          `to reach L1, and a close requested right after it leaves it ${window} s (grace + challenge period). ` +
          'Nothing was signed; retry when the block producer has caught up.', { channelId: channel, backlog, drainSecs, window });
      }
    } else if (view(materializer, 'postAdmissibleAt(uint32,uint64)(bool)', [channel, now() + drainSecs]) !== 'true') {
      throw refusal('PRODUCER_ADMISSION_POST_WINDOW',
        `channel ${channel} is frozen on L1 and its post window ends before this block can be posted (about ${drainSecs} s behind ` +
        `${backlog - 1} unfinalized producer blocks): L1 would refuse it and hold every later block of every channel, so it is ` +
        'not journaled now. The signed head is kept; retry.', { channelId: channel, backlog, drainSecs });
    }
    return { backlog, drainSecs };
  } catch (error) {
    if (error && (error.code === 'PRODUCER_ADMISSION_BACKLOG' || error.code === 'PRODUCER_ADMISSION_POST_WINDOW')) throw error;
    const text = String((error && (error.stderr || error.message)) || error).trim().slice(0, 300);
    if (phase === 'post' && !lastSeenFrozen.has(channel)) {
      console.error(`[producer-admission] channel ${channel}: the post window could not be read (${text}); the signed block is journaled anyway`);
      return null;
    }
    throw refusal('PRODUCER_ADMISSION_L1_UNREADABLE',
      `channel ${channel}: L1 or the block producer could not be read, so ${phase === 'stage' ? 'no new block is staged (nothing was signed)' : 'the block of a channel last seen frozen is not journaled'}; retry: ${text}`);
  }
}

module.exports = { assertAdmissible, assertQueueDrains, closeState };
