const { randomUUID } = require('node:crypto');
const { Router } = require('express');
const fs = require('fs');
const {
  cli,
  wc,
  RPC,
  DEVNET_CHAIN_ID,
  chainId,
  rollupOf,
  readJson,
  ensureSettlement,
  failRoute,
} = require('../lib/cli');
const { withLock } = require('../lib/lock');
const { findActiveTicket, upsertTicket } = require('../lib/tickets');
const router = Router({ mergeParams: true });

function workflowError(httpStatus, error, detail) {
  const e = new Error(error);
  e.httpStatus = httpStatus;
  e.payload = { error, ...(detail ? { detail } : {}) };
  return e;
}

function requireLegacyDevnet() {
  const id = chainId();
  if (id !== DEVNET_CHAIN_ID) {
    throw workflowError(
      409,
      'legacy full-withdrawal CLI flow is disabled on public chains',
      'Close the channel from its N-of-N signed head and exit kit instead; the cooperative close-funding route is retired on L1.',
    );
  }
}

// POST /api/v1/channel/:ch/full-withdrawal/start (W10 — returns ticket for tracking)
router.post('/start', (req, res) => {
  const ch = Number(req.params.ch);
  withLock(ch, () => {
    let ticket = findActiveTicket(ch, 'full_withdrawal');
    if (ticket) {
      return res.json({ ticketId: ticket.id, ticket });
    }
    ticket = upsertTicket(ch, {
      id: 'fw_' + randomUUID(),
      type: 'full_withdrawal',
      status: 'started',
      createdAt: Date.now(),
      updatedAt: Date.now(),
      params: {},
      steps: {
        deploy: null,
        terminalCloseProposal: null,
        terminalProducerStaging: null,
        terminalValidity: null,
        terminalProducerFinalization: null,
        terminalLiveSettlement: null,
        payoutArtifacts: null,
        close: null,
        settle: null,
        withdraw: null,
        claim: null,
      },
    });
    res.json({ ticketId: ticket.id, ticket });
  }).catch(e => {
    res.status(500).json({ error: String(e.stderr || e.message || e) });
  });
});

// GET /api/v1/channel/:ch/full-withdrawal/status (W10)
router.get('/status', (req, res) => {
  const ch = Number(req.params.ch);
  const ticket = findActiveTicket(ch, 'full_withdrawal');
  if (!ticket) {
    return res.status(404).json({ error: 'no active full withdrawal' });
  }
  res.json({ step: ticket.status, canProceed: true, ticket });
});

// POST /api/v1/channel/:ch/full-withdrawal/deploy (W10 step 1)
router.post('/deploy', (req, res) => {
  const ch = Number(req.params.ch);
  withLock(ch, () => {
    if (fs.existsSync(wc(ch, 'settlement.json'))) {
      const s = readJson(wc(ch, 'settlement.json'));
      let ticket = findActiveTicket(ch, 'full_withdrawal');
      if (ticket) {
        ticket.status = 'deploy_done';
        ticket.params.manager = s.manager;
        ticket.params.verifier = s.verifier;
        ticket.steps.deploy = { completedAt: Date.now(), manager: s.manager, verifier: s.verifier };
        upsertTicket(ch, ticket);
      }
      return res.json({ manager: s.manager, verifier: s.verifier });
    }
    // anvil: deploys as before. Real chain: throws a structured 409 naming the operator task —
    // the settlement stack must exist before the channel is funded (see lib/cli.ensureSettlement).
    const s = ensureSettlement(ch);
    let ticket = findActiveTicket(ch, 'full_withdrawal');
    if (!ticket) {
      ticket = {
        id: 'fw_' + randomUUID(),
        type: 'full_withdrawal',
        status: 'deploy_done',
        createdAt: Date.now(),
        updatedAt: Date.now(),
        params: { manager: s.manager, verifier: s.verifier },
        steps: {
          deploy: { completedAt: Date.now(), manager: s.manager, verifier: s.verifier },
          terminalCloseProposal: null,
          terminalProducerStaging: null,
          terminalValidity: null,
          terminalProducerFinalization: null,
          terminalLiveSettlement: null,
          payoutArtifacts: null,
          close: null,
          settle: null,
          withdraw: null,
          claim: null,
        },
      };
    } else {
      ticket.status = 'deploy_done';
      ticket.params.manager = s.manager;
      ticket.params.verifier = s.verifier;
      ticket.steps.deploy = { completedAt: Date.now(), manager: s.manager, verifier: s.verifier };
    }
    upsertTicket(ch, ticket);
    res.json({ manager: s.manager, verifier: s.verifier });
  }).catch(e => failRoute(res, e));
});

// Production terminal-funding phase 1. The caller receives exactly one unsigned child to pass to
// detached N-of-N signers. No request body field is allowed to choose an economic binding.

router.post('/request', (req, res) => {
  const ch = Number(req.params.ch);
  withLock(ch, () => {
    requireLegacyDevnet();
    const ticket = findActiveTicket(ch, 'full_withdrawal');
    const manager = (req.body && req.body.manager) || (ticket && ticket.params.manager);
    const sv = (req.body && req.body.verifier) || (ticket && ticket.params.verifier) || '';
    if (!manager) {
      res.status(400).json({ error: 'needs { manager } or active ticket with manager' });
      return;
    }
    if (ticket) {
      ticket.status = 'close_pending';
      upsertTicket(ch, ticket);
    }
    const out = cli(ch, ['close', manager, RPC], { CLOSE_SV: sv });
    if (ticket) {
      ticket.status = 'close_done';
      ticket.steps.close = { completedAt: Date.now() };
      upsertTicket(ch, ticket);
    }
    res.json({ ok: true, log: out });
  }).catch(e => failRoute(res, e));
});

// POST /api/v1/channel/:ch/full-withdrawal/submit (W10 step 3 — withdraw pipeline)
router.post('/submit', (req, res) => {
  const ch = Number(req.params.ch);
  withLock(ch, () => {
    requireLegacyDevnet();
    const ticket = findActiveTicket(ch, 'full_withdrawal');
    const manager = (req.body && req.body.manager) || (ticket && ticket.params.manager);
    if (!manager) {
      res.status(400).json({ error: 'needs { manager }' });
      return;
    }
    if (ticket) {
      ticket.status = 'withdraw_pending';
      upsertTicket(ch, ticket);
    }
    const out = cli(ch, ['withdraw', manager, RPC], { ROLLUP: rollupOf(ch) });
    if (ticket) {
      ticket.status = 'withdraw_done';
      ticket.steps.withdraw = { completedAt: Date.now() };
      upsertTicket(ch, ticket);
    }
    res.json({ ok: true, log: out });
  }).catch(e => failRoute(res, e));
});

// POST /api/v1/channel/:ch/full-withdrawal/finalize (W10 step 4 — settle)
router.post('/finalize', (req, res) => {
  const ch = Number(req.params.ch);
  withLock(ch, () => {
    requireLegacyDevnet();
    const ticket = findActiveTicket(ch, 'full_withdrawal');
    const manager = (req.body && req.body.manager) || (ticket && ticket.params.manager);
    if (!manager) {
      res.status(400).json({ error: 'needs { manager }' });
      return;
    }
    if (ticket) {
      ticket.status = 'settle_pending';
      upsertTicket(ch, ticket);
    }
    const out = cli(ch, ['settle', manager, RPC]);
    if (ticket) {
      ticket.status = 'settle_done';
      ticket.steps.settle = { completedAt: Date.now() };
      upsertTicket(ch, ticket);
    }
    res.json({ ok: true, log: out });
  }).catch(e => failRoute(res, e));
});

// POST /api/v1/channel/:ch/full-withdrawal/claim (W10 step 5)
// body: { manager?, slot, recipient, tokenSlot? } — tokenSlot optional, default 0 (multi-token
// §N-6: withdrawal claims are per (member slot, token slot); run once per held token).
router.post('/claim', (req, res) => {
  const ch = Number(req.params.ch);
  withLock(ch, () => {
    requireLegacyDevnet();
    const ticket = findActiveTicket(ch, 'full_withdrawal');
    const { manager, slot, recipient, tokenSlot } = req.body || {};
    const mgr = manager || (ticket && ticket.params.manager);
    if (!mgr || slot === undefined || !recipient) {
      res.status(400).json({ error: 'needs { manager, slot, recipient, tokenSlot? }' });
      return;
    }
    const ts = tokenSlot === undefined || tokenSlot === null ? '0' : String(tokenSlot);
    if (!/^[0-9]$/.test(ts)) {
      res.status(400).json({ error: 'tokenSlot must be 0..9' });
      return;
    }
    if (ticket) {
      ticket.status = 'claim_pending';
      upsertTicket(ch, ticket);
    }
    const out = cli(ch, ['claim', mgr, String(slot), RPC, ts], { CLAIM_RECIPIENT: recipient });
    if (ticket) {
      ticket.status = 'claim_done';
      ticket.steps.claim = { completedAt: Date.now() };
      upsertTicket(ch, ticket);
    }
    res.json({ ok: true, log: out });
  }).catch(e => failRoute(res, e));
});

module.exports = router;
