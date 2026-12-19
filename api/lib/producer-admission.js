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

module.exports = { assertAdmissible, closeState };
