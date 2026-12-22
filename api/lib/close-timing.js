'use strict';
// CLOSE / CANCEL TIMING (Immunefi #105667, #104920, #104992). ChannelSettlementManager refuses
//   * `requestClose` before `closeThawUntil` after a cancel            -> ChannelThawing(thawUntil)
//   * `cancelClose` before the era's first intent is
//     min(3600 s, challengePeriod / 2) old                              -> CancelTooEarly(notBefore)
//   * a second `cancelClose` of one close-intent digest, ever           -> CloseAlreadyCancelledOnce()
// `channel_member` checks these BEFORE it signs anything and prints one line on stderr:
//   close-timing-refusal: {"code","retryAt","observedAt","waitSecs"}
// (`retryAt` / `waitSecs` are null when waiting cannot help). This module reads that line out of
// a failed CLI call, so a caller schedules ONE retry at `retryAt` (or none) instead of polling a
// generic failure. A cancel that stopped at `CancelTooEarly` has already saved its proof; the
// retry submits it without proving again. No dependency: the wallet relay loads it too.
const CLOSE_TIMING_REFUSAL_RE = /close-timing-refusal: (\{[^\n]*\})/;
const CLOSE_TIMING_CODES = new Set(['ChannelThawing', 'CancelTooEarly', 'CloseAlreadyCancelledOnce', 'CancelCloseReplay']);

// `{ code, retryAt, observedAt, waitSecs, error }`, or null when `e` is not a timing refusal.
function closeTimingRefusal(e) {
  const text = [e && e.stderr, e && e.stdout, e && e.message].filter(Boolean).map(String).join('\n');
  const match = CLOSE_TIMING_REFUSAL_RE.exec(text);
  if (!match) return null;
  let refusal;
  try { refusal = JSON.parse(match[1]); } catch (error) { return null; }
  if (!refusal || !CLOSE_TIMING_CODES.has(refusal.code)) return null;
  const uint = (value) => (Number.isSafeInteger(value) && value >= 0 ? value : null);
  const detail = (/^error: (.*)$/m.exec(text) || [])[1] || refusal.code;
  return { code: refusal.code, retryAt: uint(refusal.retryAt), observedAt: uint(refusal.observedAt),
    waitSecs: uint(refusal.waitSecs), error: detail };
}

module.exports = { closeTimingRefusal };
