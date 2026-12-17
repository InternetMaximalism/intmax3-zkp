'use strict';
// POSTED-HEAD CLOSE (Immunefi #104962).
//
// A signed sub-block of a channel retires every earlier head (`lastPostedBlock`). The head it
// authorizes is recorded on L1 with the block (`IntmaxRollup.postedHeadDigest`), so a member whose
// co-signer completed the signature set, had the block posted and withheld its own signature can
// still close: `channel_member close` proves the posted head WITHOUT the member signatures
// (posted-head mode) once the block is finalized. `close` selects the mode itself:
//
//   * it holds the fully signed head and no stalled posted successor  -> ordinary close;
//   * the channel's newest signed post carries a successor this member holds a verified
//     pre-sign exit kit for, and that block is FINALIZED              -> posted-head close;
//   * the same, but the block is NOT finalized yet                    -> nothing is closable.
//     The CLI stops, before any proof is built, with one line containing
//       CLOSE_POSTED_HEAD_AWAITING_FINALIZATION ... (rollup block <n>) ... (latest finalized rollup block <m>)
//     The block either finalizes (retry: posted-head close) or is rolled back at the rollup's
//     finalize deadline (retry: the predecessor closes again). Either way the caller's only
//     correct action is to retry later; it must not treat this as a failed close, change the
//     head it asks for, or cancel anything.
//
// This module reads those two outcomes out of a CLI call so a caller can tell "wait and retry"
// from an error. No dependency: the wallet relay loads it too.
const AWAITING_FINALIZATION = 'CLOSE_POSTED_HEAD_AWAITING_FINALIZATION';
const AWAITING_RE = new RegExp(
  `${AWAITING_FINALIZATION}[\\s\\S]*?\\(rollup block (\\d+)\\)[\\s\\S]*?\\(latest finalized rollup block (\\d+)\\)`,
);
const USED_RE = /\[close\] close intent submitted on-chain in POSTED-HEAD mode \(rollup block (\d+), head (0x[0-9a-fA-F]{64})\)/;

function textOf(e) {
  if (typeof e === 'string') return e;
  return [e && e.stderr, e && e.stdout, e && e.message].filter(Boolean).map(String).join('\n');
}

const uint = (value) => {
  const n = Number(value);
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
};

// `{ code, postedBlock, latestFinalizedBlock }` when a failed `close` stopped because the posted
// head's block is not finalized yet; null for every other failure.
function postedHeadAwaitingFinalization(e) {
  const text = textOf(e);
  if (!text.includes(AWAITING_FINALIZATION)) return null;
  const match = AWAITING_RE.exec(text);
  return {
    code: AWAITING_FINALIZATION,
    postedBlock: match ? uint(match[1]) : null,
    latestFinalizedBlock: match ? uint(match[2]) : null,
  };
}

// `{ postedBlock, headDigest }` when a successful `close` submitted a posted-head close (its
// intent carries `snapshotMediumBlockNumber = postedBlock`); null for an ordinary close.
function postedHeadCloseSubmitted(output) {
  const match = USED_RE.exec(textOf(output));
  if (!match) return null;
  return { postedBlock: uint(match[1]), headDigest: match[2].toLowerCase() };
}

module.exports = { AWAITING_FINALIZATION, postedHeadAwaitingFinalization, postedHeadCloseSubmitted };
