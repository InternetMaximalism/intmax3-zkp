const { Router } = require('express');
const { withLocks } = require('../lib/lock');
const { interChannelSend, completePendingInterCredits, pendingInterCredits } = require('../lib/inter-channel-send');

const router = Router({ mergeParams: true });

// Phase 2 of an inter-channel transfer: the DESTINATION imports its pending credits. Takes the
// destination's lock only and never waits for L1 (a credit whose source block is not posted yet
// is reported `awaiting_post` and retried by the next call).
function importPendingCredits(destination) {
  return withLocks([destination], () => completePendingInterCredits(destination));
}

// What a client may know about a pending credit: no payload, no amount.
function publicPendingCredit({ txHash, sourceChannelId, recipientSlot, status, createdAt }) {
  return { txHash, sourceChannelId, recipientSlot, status, createdAt };
}

// POST /api/v1/channel/:ch/inter-channel/send (A16/W4)
// body: { debitPayload, transferDescriptor, tokenIndex? } — the moved BASE token rides INSIDE
// the signed descriptor (interChannelTx.tokenIndex, multi-token §N-4); the optional top-level
// tokenIndex is a client-intent cross-check only: when present it must match the descriptor
// (fail-closed 400 on mismatch — catches a client wiring bug before any proving/cosigning).
router.post('/send', (req, res) => {
  const ch = Number(req.params.ch);
  const requestedDescriptor = req.body && req.body.transferDescriptor;
  const destination = requestedDescriptor && Number(requestedDescriptor.destinationChannelId);
  const lockSet = Number.isSafeInteger(destination) ? [ch, destination] : [ch];
  withLocks(lockSet, async () => {
    const { debitPayload, transferDescriptor, tokenIndex } = req.body || {};
    // The crash-recoverable sequence lives in the shared module so the legacy browser relay
    // drives the identical flow. This returns once the SOURCE debit is durable and its block is
    // admitted (`credit.status: 'pending'`); the destination imports after the block is posted
    // on L1 (the hook below as soon as the publication ran, POST /receive at any time).
    const { status, body } = await interChannelSend(ch, { debitPayload, transferDescriptor, tokenIndex },
      { onSourceBlockPublished: importPendingCredits });
    res.status(status).json(body);
  }).catch(e => {
    console.error(e.stderr ? String(e.stderr) : (e.message || e));
    // A refused (uncommitted) transfer is a 409 conflict for the caller, not a server failure.
    res.status(Number.isInteger(e && e.status) ? e.status : 500).json({ error: String(e.stderr || e.message || e) });
  });
});

// POST /api/v1/channel/:ch/inter-channel/send-bulk (W5)
// NOT IMPLEMENTED: requires an E-2 circuit redesign, NOT a wallet_core wrapper.
// The ChannelUpdateAir STARK (src/regev/transfer_stark.rs) is hardcoded single-sender/
// single-recipient (4 ciphertexts, one conservation eq `before = after + sender_delta`), and
// InterChannelSendUpdateWitness::verify enforces receiver_deltas.len() == 1
// (src/circuits/channel/state_update_verifier.rs). Bulk needs the circuit to prove total
// solvency across M recipient deltas (sum(receiver_delta) == sender_delta) in one statement.
router.post('/send-bulk', (req, res) => {
  res.status(501).json({
    error: 'bulk inter-channel send not yet implemented',
    detail: 'Requires a multi-recipient E-2 STARK circuit change (ChannelUpdateAir), not just a wallet_core wrapper (A15). The current circuit and witness verifier are hardcoded to a single recipient.',
  });
});

// POST /api/v1/channel/:ch/inter-channel/receive (A17)
// `:ch` is the DESTINATION. Imports every pending credit whose source block the destination's
// own signer reads as posted on L1 (`cosign-inter-credit`), finishes the live receive and the
// credited head's exit kit, and reports what is still pending. Idempotent; safe to call on a
// timer. The body is ignored: nothing a caller sends is an input of the credit gate.
router.post('/receive', (req, res) => {
  const ch = Number(req.params.ch);
  importPendingCredits(ch).then((results) => {
    res.status(200).json({
      channel: ch,
      results,
      pending: pendingInterCredits(ch).map(publicPendingCredit),
    });
  }).catch(e => {
    console.error(e.stderr ? String(e.stderr) : (e.message || e));
    res.status(Number.isInteger(e && e.status) && e.status >= 400 && e.status <= 599 ? e.status : 500)
      .json({ error: String(e.stderr || e.message || e), pending: pendingInterCredits(ch).map(publicPendingCredit) });
  });
});

module.exports = router;
