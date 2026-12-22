// Local relay so the browser wallet can run a real send with just clicks: it serves the wallet
// static files (with COEP/COOP for SharedArrayBuffer / threads) AND exposes /api endpoints that
// invoke the CLI companion (channel_member) for the "other members". The browser does the proving;
// the relay does the native co-signing. Dev-only: localhost, self-signed TLS.
//
// TWO CHANNELS: the relay runs channels 7 and 8 side by side, each in its OWN working directory and
// each backed by its OWN real on-chain deposit (its own IntmaxRollup deployment, so every deposit is
// the first on its chain — prev hash 0 — keeping the deposit-hash keystone simple). The browser picks
// which channel to join; every /api call carries `?channel=N` so the relay routes to that channel's
// directory and runs the CLI with INTMAX_CHANNEL=N. Two channels is what makes an inter-channel
// transfer (debit channel 7 → credit channel 8) demonstrable end to end.
const express = require('express');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { readTicketsFile, writeTicketsFile, depositTicketParams } = require('./wallet-ticket-store');
const sendReceipts = require('./send-receipts');
const creditEvidence = require('./credit-evidence');
const burnOperations = require('../../api/lib/burn-operation').createBurnOperations();
// Signer-independent exit: any asset-moving CLI command (L1 deposit import included) refuses to
// sign until the resident block-producer/live-balance daemon has proved an exit kit for the exact
// successor. It lazily spawns target/release/block_producer_service on first use, against the same
// wallet-live-work/ch<N> directories this relay already writes to. `importL1Deposit` is the
// complete, crash-recoverable orchestration api/server.js already wires up (inspect -> post to the
// producer journal -> advance the live balance proof -> CLI cosign with its exit kit -> bind the
// signed snapshot -> sync off-chain heads); a bare `cli(ch, ['cosign-l1-deposit-import', ...])`
// only does the CLI step, and `liveBindSnapshot` alone fails because the live-balance proof was
// never advanced past genesis to include this deposit in the first place.
const { importL1Deposit, journalBackingDeposit } = require('../../api/lib/deposit-pipeline');
const { createCluster } = require('../../api/lib/cluster');
const producer = require('../../api/lib/block-producer');
const { closeTimingRefusal } = require('../../api/lib/close-timing');
const { postedHeadAwaitingFinalization, postedHeadCloseSubmitted } = require('../../api/lib/posted-head-close');
const lateIncomingHead = require('../../api/lib/late-incoming-head');
const { flushPublishedHead } = require('../../api/lib/producer-head');
const depositSequencer = require('../../api/lib/deposit-sequencer');
const validityDeployment = require('../../api/lib/validity-deployment');
const { createPwSettlement } = require('./pw-settlement');
const { installHeadExitKit, cliWithPreparedExitKit, acknowledgePreparedExitKit, debitRequestId, OPERATION_FILE: EXIT_KIT_OPERATION_FILE } = require('../../api/lib/exit-kit');
const { interChannelSend, pendingInterTransfer, resumePendingInterTransfer, pendingInterCredits, completePendingInterCredits } = require('../../api/lib/inter-channel-send');

// A `channel_member` failure prints its real diagnosis to STDOUT and only the persistent insecure-
// keys banner to STDERR, so reporting `e.stderr` alone hides the cause. Combine message, stdout and
// stderr (stripping the banner noise) into one readable error string for API responses and logs.
// The insecure-test-keys banner the CLI prints on stderr is an operator notice, not part of the
// error: strip it from every stream, including the `Command failed:` message execFileSync builds
// from stderr, and keep each distinct line once.
const stripBanner = (text) => String(text)
  .split('\n')
  .filter((l) => l.trim() && !l.startsWith('!!') && !/INSECURE DETERMINISTIC KEYS/.test(l))
  .join('\n');
function fullCliError(e) {
  const parts = [];
  if (e && e.message) parts.push(stripBanner(e.message));
  for (const stream of [e && e.stdout, e && e.stderr]) {
    if (!stream) continue;
    const text = stripBanner(stream);
    if (text.trim()) parts.push(text);
  }
  const seen = new Set();
  return parts.join('\n').split('\n').filter((l) => (seen.has(l) ? false : seen.add(l))).join('\n') || String(e);
}
const { execFileSync, spawn } = require('child_process');
const { createBatchWindow, projectToSlim, partitionByAnchor } = require('./batch-window');
const { publicBacking } = require('./public-backing');
const { installBrowserClaimRoutes } = require('./browser-claim-routes');

const ROOT = __dirname; // hosting/wallet/ — serves wallet-live.html + wallet-worker.js
const REPO = path.join(ROOT, '..', '..'); // repo root — target/, self_certs/, contracts/, pkg/, wallet-live-work/ live here (two levels up from hosting/wallet/)
const WORK = process.env.INTMAX_WORK_DIR || path.join(REPO, 'wallet-live-work');
const CLI = process.env.CHANNEL_MEMBER_BIN || path.join(REPO, 'target', 'release', 'channel_member');
// Dev port. Defaults to 8000 (HTTPS) + 8001 (HTTP); override with RELAY_PORT to run a second relay
// alongside an existing one. Validated: a malformed/out-of-range value is a hard startup error
// rather than a silent fall back to a port another process may already own.
const PORT = (() => {
  const raw = process.env.RELAY_PORT;
  if (raw === undefined || raw === '') return 8000;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 65534) {
    console.error(`RELAY_PORT must be an integer in 1..65534 (got ${JSON.stringify(raw)})`);
    process.exit(1);
  }
  return n;
})();
const CHANNELS = (process.env.INTMAX_CHANNELS || '7,8,9,10').split(',').map(Number);
if (!CHANNELS.length || CHANNELS.some(ch => !Number.isSafeInteger(ch) || ch <= 0)) throw new Error('invalid INTMAX_CHANNELS');

// The relay runs against the local Anvil devnet (31337) in development and against a public chain
// in production. The chain id is read from the configured RPC (api/lib/cli caches it) — never from
// a label — and every Anvil-only convenience below is gated on it.
const DEVNET_CHAIN_ID = 31337;
const relayChainId = () => require('../../api/lib/cli').chainId();
const isDevnet = () => relayChainId() === DEVNET_CHAIN_ID;
// Refuse an Anvil-only route on a public chain with an explicit, non-500 answer.
function requireDevnet(res, what) {
  if (isDevnet()) return true;
  res.status(501).json({ code: 'DEVNET_ONLY', error: `${what} is only available on the local devnet (chain ${DEVNET_CHAIN_ID}); this relay serves chain ${relayChainId()}.` });
  return false;
}

// What this deployment can do for a browser. On a public chain:
//  * a deposit and a partial withdrawal (burn, then settle on L1) are offered only on a rollup
//    verified to finalize this producer's blocks (api/lib/validity-deployment.js): every exit needs
//    a finalized validity proof and the rollup has no refund path, so a deposit anywhere else could
//    never be withdrawn, and a burn there could never be settled. Unknown until the startup check
//    has run, and closed until then. Settlement runs in the background (hosting/wallet/
//    pw-settlement.js): its L1 steps wait for finality, and the manager's challenge lasts a day;
//  * closing a channel (close / settle / withdraw) is an operator decision on a SHARED channel.
//    The relay signs it with every co-signer key, so a browser request must never trigger it.
let settlementReadiness = { ok: false, reason: 'the relay is still checking that this rollup can settle withdrawals' };
// The resident validity prover must be configured before the block producer starts; a rollup
// verified only later (after a transient read failure) settles withdrawals after a restart.
let validityConfigured = false;
// A burn is accepted only while the operator can fund its L1 settlement at once. The rollup holds
// the operator's prepaid posting bond and accepts each post only while the bond covers its
// `baseStake` plus `postStake` per unfinalized post (both set at deployment; released by the
// finalization). Every producer block not yet on L1, plus the burn's own, is one more post; the
// operator tops the bond up with those posts, and the settlement's transactions need gas (about
// 0.1 ETH on the rehearsal). A burn the operator cannot settle holds its channel and the burned
// funds until someone funds the operator.
let bondStakes = null; // { base, perPost } of the rollup, immutable
const SETTLEMENT_GAS_RESERVE_WEI = BigInt(process.env.SETTLEMENT_GAS_RESERVE_WEI || String(2n * 10n ** 17n));
let settlementFunding = { ok: false, reason: "the relay is still checking the operator's funds for L1 settlement" };
const settlementEnabled = () => isDevnet() || (settlementReadiness.ok && validityConfigured);
const capabilities = () => ({
  partialWithdrawal: isDevnet() || (settlementEnabled() && settlementFunding.ok), channelClose: isDevnet(),
  deposit: isDevnet() || settlementReadiness.ok, settlement: isDevnet() ? 'interactive' : 'background',
});
function unavailableReasons() {
  if (isDevnet()) return {};
  if (!settlementReadiness.ok) return { deposit: settlementReadiness.reason, partialWithdrawal: settlementReadiness.reason };
  if (!validityConfigured) return { partialWithdrawal: 'the rollup was verified after the block producer started; restart the relay to settle withdrawals' };
  return settlementFunding.ok ? {} : { partialWithdrawal: settlementFunding.reason };
}
const ethText = (wei) => (Number(wei / 10n ** 12n) / 1e6).toString();
let operatorAddress = null;
async function checkSettlementFunding() {
  if (!settlementEnabled() || isDevnet()) return settlementFunding;
  try {
    const helper = require('../../api/lib/cli');
    const rollup = settlementReadiness.record.rollup;
    const read = (args) => helper.sh('cast', [...args, '--rpc-url', RPC], { stdio: 'pipe' }).trim()
      .split('\n').map(line => BigInt(line.trim().split(/\s+/)[0]));
    operatorAddress = operatorAddress || helper.l1SignerAddress();
    bondStakes = bondStakes || { base: read(['call', rollup, 'baseStake()(uint256)'])[0],
      perPost: read(['call', rollup, 'postStake()(uint256)'])[0] };
    const head = BigInt((await producer.status()).blockNumber);
    const [onL1] = read(['call', rollup, 'blockNumber()(uint64)']);
    const [bond, posted, released] = read(['call', rollup, 'bonds(address)(uint96,uint48,uint48)', operatorAddress]);
    const [balance] = read(['balance', operatorAddress]);
    const posts = (head > onL1 ? head - onL1 : 0n) + 1n;
    const unfinalized = posted - released + posts;
    const required = bondStakes.base + unfinalized * bondStakes.perPost;
    const topUp = required > bond ? required - bond : 0n;
    const needed = topUp + SETTLEMENT_GAS_RESERVE_WEI;
    settlementFunding = balance >= needed ? { ok: true } : { ok: false, reason: `the operator cannot fund the L1 settlement of a `
      + `withdrawal now: it needs ${ethText(needed)} ETH (${ethText(topUp)} ETH more posting bond for ${posts} block posts — a `
      + `${ethText(bondStakes.base)} ETH base plus ${ethText(bondStakes.perPost)} ETH per unfinalized post, returned after `
      + `finalization — plus gas) and has ${ethText(balance)} ETH` };
  } catch (e) {
    settlementFunding = { ok: false, reason: "could not check the operator's funds for L1 settlement: " + String((e && e.message) || e).split('\n')[0] };
  }
  return settlementFunding;
}
function requireCapability(res, name, what) {
  if (capabilities()[name]) return true;
  const why = unavailableReasons()[name];
  res.status(501).json({ code: 'NOT_AVAILABLE', capability: name,
    error: `${what} is not available on this deployment (chain ${relayChainId()})${why ? ': ' + why : ''}. Nothing was signed or sent.` });
  return false;
}
// Re-read on a transient chain-read failure only: a missing or mismatched record needs an operator.
// `onReady` runs once, when the rollup is first found verified.
function checkSettlementReadiness(onReady = () => {}) {
  try {
    const rollup = validityDeployment.servedRollup(CHANNELS);
    settlementReadiness = rollup ? validityDeployment.readiness(rollup) : { ok: false, reason: 'no channel is backed by a rollup yet' };
  } catch (e) {
    settlementReadiness = { ok: false, reason: String((e && e.message) || e).split('\n')[0] };
  }
  if (settlementReadiness.ok) {
    console.log(`deposits and withdrawals enabled: rollup ${settlementReadiness.record.rollup} verified to finalize this producer's blocks`);
    onReady(settlementReadiness.record.rollup);
  } else {
    console.error(`deposits and withdrawals disabled: ${settlementReadiness.reason}`);
    if (settlementReadiness.transient) setTimeout(() => checkSettlementReadiness(onReady), 60 * 1000).unref();
  }
}

fs.mkdirSync(WORK, { recursive: true });
const chDir = (ch) => path.join(WORK, 'ch' + ch);
const wc = (ch, n) => path.join(chDir(ch), n);
// Validate the channel from the request against the known set (never trust a raw query value as a
// path component). Defaults to the first channel.
// `?channel=` is REQUIRED on every channel route. An unknown/missing channel used to fall back to
// CHANNELS[0] silently, so a typo (`?channel=8x`) joined, co-signed or imported into channel 7.
function reqChannel(req) {
  const raw = req.query && req.query.channel;
  const c = /^\d+$/.test(String(raw ?? '')) ? Number(raw) : NaN;
  if (!CHANNELS.includes(c)) {
    throw Object.assign(new Error(`unknown channel ${JSON.stringify(raw ?? null)}; this relay serves channels ${CHANNELS.join(', ')}`), { status: 400 });
  }
  return c;
}
// Answer a route error: 400 for a bad request, 409 for a stale anchor, 500 otherwise.
function sendRouteError(res, e) {
  const error = fullCliError(e);
  console.error(error);
  const status = e && Number.isInteger(e.status) && e.status >= 400 && e.status <= 599
    ? e.status : (e && e.staleAnchor ? 409 : 500);
  const coded = e && (e.code === 'NOT_AVAILABLE' || e.code === 'LATE_CLAIM_START_NOT_ATTESTED'
    || e.code === 'LATE_RECIPIENT_HEAD_NOT_CLOSED_HEAD' || e.code === 'LATE_SIGNED_HEAD_NOT_REGISTERED_MEMBER_SET');
  res.status(status).json(coded ? { error, code: e.code } : { error });
}
// Close / cancel timing rules of the Manager (Immunefi #105667, #104920, #104992): the CLI refused
// before signing and named the L1 time to come back at (null: never). Answer 409 with it so the
// caller schedules one retry instead of polling a 500 (api/lib/close-timing.js).
function sendCloseRouteError(res, e) {
  const refusal = closeTimingRefusal(e);
  if (!refusal) return sendRouteError(res, e);
  console.error(fullCliError(e));
  if (refusal.waitSecs !== null) res.set('Retry-After', String(Math.max(1, refusal.waitSecs)));
  res.status(409).json(refusal);
}
// ---- Delegate views (src/slot_view.rs) ---------------------------------------------------------
// A delegate holds only its own slot: the relay serves it the signed head's header, its own row
// and that row's Merkle path — never the full snapshot. The CLI projects the PUBLISHED snapshot
// file without the channel lock (`slot-view --snapshot`), and the result is cached per (snapshot
// file identity, selector) so polls never re-run it for an unchanged head.
const PK_G_RE = /^0x[0-9a-fA-F]{64}$/;
const viewCache = new Map();
let viewSeq = 0;
function publishedSnapshotStamp(ch) {
  const st = fs.statSync(wc(ch, 'channel_snapshot.json'));
  return `${st.ino}:${st.mtimeMs}:${st.size}`;
}
function cliProjection(ch, command, selectorArgs, cacheKey) {
  const key = `${ch}|${command}|${publishedSnapshotStamp(ch)}|${cacheKey}`;
  const hit = viewCache.get(key);
  if (hit) return hit;
  const out = `${command}.${process.pid}.${++viewSeq}.json`;
  try {
    cli(ch, [command, out, '--snapshot', 'channel_snapshot.json', ...selectorArgs]);
    const text = fs.readFileSync(wc(ch, out), 'utf8');
    if (viewCache.size > 1024) viewCache.clear();
    viewCache.set(key, text);
    return text;
  } finally { try { fs.unlinkSync(wc(ch, out)); } catch (_) {} }
}
// The signed head's view of the slot holding `pkG` (or of `slot`), as JSON text.
function slotViewText(ch, { pkG, slot }) {
  const text = pkG
    ? cliProjection(ch, 'slot-view', ['--pk-g', pkG], 'g' + pkG.toLowerCase())
    : cliProjection(ch, 'slot-view', ['--slots', String(slot)], 's' + slot);
  const views = JSON.parse(text);
  const keys = Object.keys(views);
  if (keys.length !== 1) throw new Error('slot-view returned ' + keys.length + ' views');
  return JSON.stringify(views[keys[0]]);
}
function requesterPkG(req) {
  const raw = req.query && req.query.pkG;
  if (raw === undefined) return null;
  if (!PK_G_RE.test(String(raw))) throw Object.assign(new Error('pkG must be 0x + 64 hex chars'), { status: 400 });
  return String(raw);
}
// What a delegate learns about a head it did not hold: its version and digest. It then fetches
// its own slot view (/api/view) — the relay never hands a delegate the full successor state.
function headAck(state) {
  const bs = (state && (state.balanceState || state.balance_state)) || {};
  return { stateVersion: bs.stateVersion ?? bs.state_version, digest: state && state.digest };
}
// The reply for a route that used to return the full snapshot: the requester's own view when it
// names itself (`pkG`), otherwise only the head acknowledgement.
function delegateReply(ch, req, res, extra) {
  const pkG = requesterPkG(req);
  if (pkG) {
    const view = JSON.parse(slotViewText(ch, { pkG }));
    return res.json(extra ? { ...view, ...extra } : view);
  }
  const snap = JSON.parse(fs.readFileSync(wc(ch, 'channel_snapshot.json'), 'utf8'));
  return res.json({ ...headAck(snap.state), ...(extra || {}) });
}

// A delegate's inter-channel debit / burn arrives SLIM (no proposed successor: it holds only its
// slot view). Rebuild the full payload once, under the channel lock, against this host's head
// (`inflate-debit`) so the producer and recovery paths keep handling full payloads. The result is
// kept per slim payload, so a retry of the same request reuses the same full payload even after
// the head moved on.
function fullDebitPayload(ch, debitPayload) {
  if (!debitPayload || !debitPayload.proposedDigest) return debitPayload;
  const key = require('crypto').createHash('sha256').update(JSON.stringify(debitPayload)).digest('hex');
  const dir = wc(ch, 'slim_debits');
  const file = path.join(dir, key + '.json');
  if (fs.existsSync(file)) return JSON.parse(fs.readFileSync(file, 'utf8'));
  fs.mkdirSync(dir, { recursive: true });
  const slimFile = path.join('slim_debits', key + '.slim.json');
  const outFile = path.join('slim_debits', key + '.tmp.json');
  fs.writeFileSync(wc(ch, slimFile), JSON.stringify(debitPayload));
  try {
    cli(ch, ['inflate-debit', slimFile, outFile]);
  } catch (e) {
    // Built on a head the channel has since left: the wallet must rebuild from its new view (409,
    // like a stale /api/cosign anchor), not a relay failure.
    if (/anchor is not the channel head/.test(fullCliError(e))) e.staleAnchor = true;
    // The route is open: a payload that does not inflate leaves nothing on disk.
    for (const leftover of [slimFile, outFile]) fs.rmSync(wc(ch, leftover), { force: true });
    throw e;
  }
  fs.renameSync(wc(ch, outFile), file);
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

// The inter-channel route's body carries both channels' full signed heads for the relay's own
// recovery; a delegate is answered with their acknowledgements only.
function delegateInterBody(body) {
  if (!body || body.error) return body;
  const { sourceHead, aHead, destSnapshot, ...rest } = body;
  const source = sourceHead || aHead;
  return {
    ...rest,
    ...(source ? { sourceHead: headAck(source) } : {}),
    ...(destSnapshot && destSnapshot.state ? { destHead: headAck(destSnapshot.state) } : {}),
  };
}

// The CLI prints the insecure-test-keys notice on stderr on every run. It is an operator notice
// for the relay log, never part of a wallet-facing error: strip it (and the blank lines around
// it) from every stream of a failed command at the source, so no route can leak it to a browser.
const BANNER_LINE = /^!!|INSECURE DETERMINISTIC KEYS/;
function stripCliBanner(text) {
  return String(text).split('\n').filter((l) => !BANNER_LINE.test(l)).join('\n').replace(/\n{3,}/g, '\n\n').trim();
}
function sanitizeCliError(e) {
  if (!e || typeof e !== 'object') return e;
  for (const k of ['message', 'stderr', 'stdout']) if (typeof e[k] === 'string') e[k] = stripCliBanner(e[k]);
  return e;
}
function cli(ch, args, extraEnv) {
  console.log(`  $ INTMAX_CHANNEL=${ch} channel_member ${args.join(' ')}`);
  try {
    return execFileSync(CLI, args, {
      cwd: chDir(ch),
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
      timeout: Number(process.env.INTMAX_CLI_TIMEOUT_MS || 1_200_000),
      env: { ...process.env, INTMAX_CHANNEL: String(ch), ...(extraEnv || {}) },
    });
  } catch (e) { throw sanitizeCliError(e); }
}

// Per-channel mutex: serialize all mutating CLI calls to prevent concurrent state corruption.
// A partial withdrawal never holds its channel: the burn is an inter-channel send, paid on L1 by
// its withdrawal proof, and the channel keeps advancing meanwhile (hosting/wallet/pw-settlement.js).
const _chLocks = {};
function withLock(ch, fn) {
  if (!_chLocks[ch]) _chLocks[ch] = Promise.resolve();
  const prev = _chLocks[ch];
  const run = async () => {
    // A pending burn owns this head. Finish its exact request before any later mutation can
    // invalidate the saved proof, including an incoming transfer targeting this channel.
    if (burnOperations.pending(ch)) await burnOperations.run(ch, {}, {
      findActiveTicket, upsertTicket,
      getTicket: (channel,id) => readTickets(channel).concat(readHistory(channel)).find(t => t.id === id),
    });
    return fn();
  };
  const next = prev.then(run, run);
  _chLocks[ch] = next.catch(() => {});
  return next;
}

// ─── Cluster co-signing (N <= 8 hosts, N-to-N signature exchange; api/lib/cluster.js) ────────
// Enabled by INTMAX_CLUSTER_SELF_URL (this relay's URL as the peers reach it) and
// INTMAX_CLUSTER_PEERS (JSON: [{"url":"http://host:8001","slots":[1]}, ...]). This host signs the
// slots in INTMAX_CLUSTER_SIGN_SLOTS (default: every slot its cli_state controls) with
// `cosign-partial`, exchanges signatures with the peers over /api/cluster/*, and adopts the N-of-N
// head with `cosign-merge`. Timings (ms, overridable for tests): INTMAX_CLUSTER_WARN_MS (60 s
// CLOSE WARNING naming the missing slots — holders supply them), INTMAX_CLUSTER_HALT_MS (5 min →
// channel HALTED, mutating routes answer 503), INTMAX_CLUSTER_CLOSE_MS (24 h halted → close at the
// last fully signed state through `close` with the ACTIVE settlement binding). Unset → the
// single-host `cosign` path, unchanged.
const clusterSelfUrl = process.env.INTMAX_CLUSTER_SELF_URL || '';
const clusterPeers = (() => {
  const raw = process.env.INTMAX_CLUSTER_PEERS;
  if (!raw) return null;
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed)) throw new Error('INTMAX_CLUSTER_PEERS must be a JSON array');
  return parsed.map((p) => ({ url: String(p.url), slots: (p.slots || []).map(Number) }));
})();
const clusterSignSlots = (process.env.INTMAX_CLUSTER_SIGN_SLOTS || '').split(',').map((t) => t.trim()).filter(Boolean).map(Number);
const clusterMs = (name, dflt) => { const v = parseInt(process.env[name] || '', 10); return Number.isFinite(v) && v > 0 ? v : dflt; };

// J1-03: the peer routes (/api/cluster/propose|signature|missing|halt) are on the open listener.
// Every peer request carries an HMAC-SHA256 under INTMAX_CLUSTER_SECRET over its route, a
// timestamp and its JSON body; a host without the secret neither sends nor accepts one.
const CLUSTER_SECRET = process.env.INTMAX_CLUSTER_SECRET || '';
const CLUSTER_MAX_SKEW_MS = 5 * 60 * 1000;
const clusterMac = (route, timestamp, bodyText) => crypto.createHmac('sha256', CLUSTER_SECRET)
  .update(`${route}|${timestamp}|${bodyText}`).digest('hex');

function readCliState(ch) { return JSON.parse(fs.readFileSync(wc(ch, 'cli_state.json'), 'utf8')); }
function readSnapshot(ch) { return JSON.parse(fs.readFileSync(wc(ch, 'channel_snapshot.json'), 'utf8')); }

// channel -> L1 time before which the Manager refuses a close request (ChannelThawing).
const autoCloseNotBefore = new Map();
const cluster = (clusterSelfUrl && clusterPeers) ? createCluster({
  self: { url: clusterSelfUrl, slots: clusterSignSlots },
  peers: clusterPeers,
  memberCount: (ch) => Number(readSnapshot(ch).record.memberCount),
  warnMs: clusterMs('INTMAX_CLUSTER_WARN_MS', 60_000),
  haltMs: clusterMs('INTMAX_CLUSTER_HALT_MS', 300_000),
  closeMs: clusterMs('INTMAX_CLUSTER_CLOSE_MS', 86_400_000),
  watchdogMs: clusterMs('INTMAX_CLUSTER_WATCHDOG_MS', 60_000),
  // This host's slot signatures over the gated successor (head NOT advanced).
  signPartial: (ch, payload) => withLock(ch, () => {
    fs.writeFileSync(wc(ch, 'payload.json'), JSON.stringify(payload));
    const env = clusterSignSlots.length ? { INTMAX_CLUSTER_SIGN_SLOTS: clusterSignSlots.join(',') } : {};
    cli(ch, ['cosign-partial', 'payload.json', 'partial_cosign.json'], env);
    return JSON.parse(fs.readFileSync(wc(ch, 'partial_cosign.json'), 'utf8'));
  }),
  // Verify every pooled signature and adopt the N-of-N head; exit 3 = still incomplete.
  merge: (ch, payload, signatures) => withLock(ch, async () => {
    fs.writeFileSync(wc(ch, 'payload.json'), JSON.stringify(payload));
    fs.writeFileSync(wc(ch, 'cluster_signatures.json'), JSON.stringify(signatures));
    try {
      cli(ch, ['cosign-merge', 'payload.json', 'cluster_signatures.json', 'cosigned.json']);
    } catch (e) {
      if (e && e.status === 3) {
        const line = String(e.stdout || '').trim().split('\n').pop();
        try { return JSON.parse(line); } catch (_) { /* fall through */ }
      }
      throw e;
    }
    // The live balance must follow EVERY signed head one step at a time (it refuses a bind that
    // skips a version), so bind + sync the producer head right after the N-of-N is adopted.
    await flushPublishedHead(ch);
    return { complete: true, state: JSON.parse(fs.readFileSync(wc(ch, 'cosigned.json'), 'utf8')) };
  }),
  post: async (url, path, body) => {
    if (!CLUSTER_SECRET) throw new Error('INTMAX_CLUSTER_SECRET is unset: cluster peer requests are not sent');
    const bodyText = JSON.stringify(body), timestamp = String(Date.now());
    const r = await fetch(url.replace(/\/$/, '') + path, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'x-intmax-cluster-timestamp': timestamp,
        'x-intmax-cluster-signature': clusterMac(path, timestamp, bodyText) }, body: bodyText,
    });
    const text = await r.text();
    if (!r.ok) throw new Error(`${path} -> ${r.status} ${text.slice(0, 300)}`);
    return text ? JSON.parse(text) : null;
  },
  persistHalt: (ch, info) => {
    const f = wc(ch, 'cluster_halt.json');
    if (info) fs.writeFileSync(f, JSON.stringify(info)); else if (fs.existsSync(f)) fs.unlinkSync(f);
  },
  loadHalt: (ch) => { try { return JSON.parse(fs.readFileSync(wc(ch, 'cluster_halt.json'), 'utf8')); } catch (_) { return null; } },
  // Node-program rule: a channel halted for 24 h is closed at its LAST fully signed state (the
  // head every host adopted) through the ACTIVE settlement binding; never at the stalled proposal.
  onAutoClose: (ch, info) => withLock(ch, () => {
    // Immunefi #105667: after a cancel no close can be requested before `closeThawUntil`
    // (ChannelThawing). The watchdog calls this every tick; inside a thaw it must not start the
    // close CLI again and again, so the refusal's time is remembered and awaited.
    const thawUntil = autoCloseNotBefore.get(Number(ch));
    if (thawUntil && Date.now() / 1000 < thawUntil) {
      throw new Error(`auto-close waits for the close thaw: no close can be requested before L1 time ${thawUntil} (ChannelThawing)`);
    }
    autoCloseNotBefore.delete(Number(ch));
    const st = readCliState(ch);
    const manager = process.env.INTMAX_CLUSTER_CLOSE_MANAGER
      || (st.settlement_binding && st.settlement_binding.manager) || '';
    if (!manager) throw new Error('no ACTIVE settlement binding / INTMAX_CLUSTER_CLOSE_MANAGER to close against');
    const head = readSnapshot(ch).state;
    console.error(`[cluster] channel ${ch}: auto-closing at v${head.balanceState.stateVersion} (halted since ${new Date(info.since).toISOString()}, missing ${JSON.stringify(info.missing)})`);
    let out;
    try {
      // H6-02: no CLOSE_SV. The CLI reads that variable as the settlement VERIFIER address and
      // refuses one that differs from the ACTIVE binding's; a state version there made every
      // auto-close die at its first check. Unset, the CLI takes the verifier from the binding.
      out = cli(ch, ['close', manager, RPC]);
    } catch (e) {
      const refusal = closeTimingRefusal(e);
      if (refusal && refusal.code === 'ChannelThawing' && refusal.retryAt !== null) autoCloseNotBefore.set(Number(ch), refusal.retryAt);
      // Immunefi #104962: the newest signed post carries a head whose rollup block is not
      // finalized yet; neither it nor the local head is closable until it is. Surface the
      // marker so the watchdog reports a wait (it retries every tick) instead of a failure.
      const waiting = postedHeadAwaitingFinalization(e);
      if (waiting) {
        throw Object.assign(new Error(`${waiting.code}: (rollup block ${waiting.postedBlock}) is not finalized (latest finalized rollup block ${waiting.latestFinalizedBlock})`), { code: waiting.code, postedHead: waiting });
      }
      throw e;
    }
    // Immunefi #104962: `close` itself selects posted-head mode when the channel's newest
    // finalized signed post recorded a successor this host holds an exit kit for but not every
    // co-signer's signature. The closed head is then that successor, not the local head.
    const postedHead = postedHeadCloseSubmitted(out);
    return { manager, stateVersion: head.balanceState.stateVersion, ...(postedHead ? { postedHead } : {}), log: String(out).slice(-2000) };
  }),
}) : null;
if (cluster) console.log(`[cluster] enabled: self ${clusterSelfUrl} slots ${JSON.stringify(clusterSignSlots)}, peers ${JSON.stringify(clusterPeers)}`);
// Standby replica of every channel's private base state on each peer (api/lib/live-replica.js).
const liveReplica = require('../../api/lib/live-replica');
if (cluster) {
  liveReplica.configure({ selfUrl: clusterSelfUrl, peers: clusterPeers, log: console });
  if (!liveReplica.enabled()) console.error('[live-replica] INTMAX_CLUSTER_SECRET is unset: the private base state is NOT replicated to the peers');
}

// ---- Ticket persistence (one JSON array per channel) ----------------------------------------
// tickets.json     = ACTIVE tickets (+ terminal ones for a short TTL, so an in-flight UI can react).
// ticket_history.json = DURABLE log of every ticket that reached its terminal state (deposits AND
//                       withdrawals), never TTL-pruned, capped at HISTORY_CAP. This is what the
//                       "Processed" list reads.
const TICKET_FILE = 'tickets.json';
const HISTORY_FILE = 'ticket_history.json';
const TICKET_TTL = 3600_000;
const HISTORY_CAP = 200;
// A partial withdrawal ends settled, or abandoned by an owner decision when its L1 settlement could
// not run (its burned amount is then never settled; the channel is released).
const TERMINAL = { partial_withdrawal: ['settle_done', 'abandoned'], deposit: ['import_done'], full_withdrawal: ['claim_done'] };
const isTerminal = (t) => (TERMINAL[t.type] || []).includes(t.status);

function readTickets(ch) {
  const tickets = readTicketsFile(wc(ch, TICKET_FILE));
  const completed = new Map(readHistory(ch).filter(isTerminal).map(t => [t.id, t]));
  return tickets.map(t => completed.get(t.id) || t);
}
function writeTickets(ch, tickets) {
  writeTicketsFile(wc(ch, TICKET_FILE), tickets);
}
function readHistory(ch) {
  return readTicketsFile(wc(ch, HISTORY_FILE));
}
// Record a terminal ticket in the durable history (upsert by id so re-terminal writes don't dup).
function archiveTicket(ch, ticket) {
  const hist = readHistory(ch);
  const idx = hist.findIndex(t => t.id === ticket.id);
  const entry = { ...ticket, archivedAt: Date.now() };
  if (idx >= 0) hist[idx] = entry; else hist.push(entry);
  writeTicketsFile(wc(ch, HISTORY_FILE), hist.slice(-HISTORY_CAP));
}
function findActiveTicket(ch, type) {
  const open = readTickets(ch).filter(t => t.type === type && !isTerminal(t));
  // H5-03: a partial withdrawal that only awaits its recipient's pull never hides the one in
  // progress behind it (several may await their recipients at once).
  return open.find(t => type !== 'partial_withdrawal' || t.status !== 'claim_pending') || open[0];
}
function upsertTicket(ch, ticket) {
  const tickets = readTickets(ch);
  const idx = tickets.findIndex(t => t.id === ticket.id);
  ticket.updatedAt = Date.now();
  if (idx >= 0) tickets[idx] = ticket; else tickets.push(ticket);
  const now = Date.now();
  const kept = tickets.filter(t =>
    !isTerminal(t) || (now - t.updatedAt) < TICKET_TTL
  );
  if (isTerminal(ticket)) archiveTicket(ch, ticket);
  writeTickets(ch, kept); // durable "processed" record (deposits + withdrawals)
  return ticket;
}

// The rollup address backing channel `ch` (recorded by setup-backing in channel_backing.json).
function rollupOf(ch) {
  const b = JSON.parse(fs.readFileSync(wc(ch, 'channel_backing.json'), 'utf8'));
  if (!b.rollup) throw new Error('channel has no rollup in channel_backing.json (run setup-backing)');
  return b.rollup;
}

// L1 settlement of partial withdrawals: in the background on a public chain, inside the wallet's
// Step 2 requests on the devnet (hosting/wallet/pw-settlement.js).
const pwSettlement = createPwSettlement({
  cli: require('../../api/lib/cli'), walletL1: require('../../api/lib/wallet-l1'),
  live: require('../../api/lib/partial-withdrawal-live'), pull: require('../../node/common/partial-withdrawal-pull'),
  withLock, findActiveTicket, upsertTicket,
  enabled: settlementEnabled, background: () => !isDevnet(),
});

// ── Token DISPLAY metadata (multi-token detail2 §N-1/§N-7, threat model TM-10b) ───────────────
//
// SECURITY CONTRACT: symbol / name / decimals carry ZERO authority. The authoritative token
// identity is the base `token_index` — proof-bound in the circuits and set-once on-chain in
// `IntmaxRollup.tokenAddressOf(uint32)`. Showing "USDC" over a worthless token is a user-funds
// attack, so metadata is served ONLY for entries whose manifest address was read back EQUAL from
// the on-chain registry. Everything else is served as null and the wallet falls back to the raw
// base index. Dev twin of the same block in wallet-relay-ec2.js; both share ONE implementation
// (node/common/token-registry.js) so the validation rules cannot drift between them.
let tokenRegistryModule = null;
(function loadTokenRegistryModule() {
  const candidates = [
    process.env.TOKEN_REGISTRY_MODULE,
    path.join(REPO, 'node', 'common', 'token-registry.js'),
    path.join(ROOT, 'token-registry.js'),
  ].filter(Boolean);
  for (const c of candidates) {
    try { if (fs.existsSync(c)) { tokenRegistryModule = require(c); return; } } catch (e) { /* try next */ }
  }
  console.warn('⚠ token-registry module not found — /api/tokens serves raw base indices with null metadata');
})();

const TOKEN_REGISTRIES = {}; // ch -> TokenRegistry (verified asynchronously at startup)
function loadTokenManifests(rpcUrl) {
  if (!tokenRegistryModule) return;
  for (const ch of CHANNELS) {
    const p = process.env.TOKENS_MANIFEST || wc(ch, 'tokens.json');
    if (!fs.existsSync(p)) continue; // no manifest is a valid state: raw base indices
    let reg;
    try {
      reg = tokenRegistryModule.TokenRegistry.fromFile(p);
    } catch (e) {
      console.error(`channel ${ch}: invalid token manifest ${p}: ${e.message}`);
      process.exit(1); // fail closed, same as the EC2 relay
    }
    TOKEN_REGISTRIES[ch] = reg;
    (async () => {
      try {
        await reg.verifyAgainstChain(rpcUrl, rollupOf(ch), { logger: console });
        console.log(`channel ${ch}: tokens ${JSON.stringify(reg.summary())}`);
      } catch (e) {
        // A CONTRADICTION (manifest address != the set-once on-chain value) is the mislabelling
        // hazard itself — refuse to keep running with it.
        console.error(`channel ${ch}: token manifest contradicts the chain: ${e.message}`);
        process.exit(1);
      }
    })();
  }
}

// Per-token channel view for the wallet. The slots and their base indices come from the CHANNEL's
// OWN signed registry (the cosigned snapshot) — the manifest only answers "what may this base
// index be CALLED", and only when chain-verified.
function channelTokens(ch) {
  const snap = JSON.parse(fs.readFileSync(wc(ch, 'channel_snapshot.json'), 'utf8'));
  const st = (snap && (snap.state || snap.State)) || {};
  const bs = st.balanceState || st.balance_state || {};
  const fund = st.channelFund || st.channel_fund || {};
  const tokenCount = bs.tokenCount != null ? bs.tokenCount : (bs.token_count != null ? bs.token_count : 1);
  const registry = bs.tokenRegistry || bs.token_registry || [];
  const amounts = fund.amounts || [];
  const meta = TOKEN_REGISTRIES[ch] || null;
  const tokens = [];
  for (let t = 0; t < tokenCount; t++) {
    const tokenIndex = registry[t] !== undefined ? registry[t] : 0;
    const md = meta
      ? meta.metadataFor(tokenIndex)
      : { symbol: null, name: null, decimals: null, address: null, native: tokenIndex === 0, verified: false };
    tokens.push({
      tokenSlot: t,
      tokenIndex,
      symbol: md.symbol,
      name: md.name,
      decimals: md.decimals,
      address: md.address,
      native: md.native,
      verified: md.verified,
      fundAmount: amounts[t] !== undefined ? String(amounts[t]) : '0',
    });
  }
  return { tokenCount, tokens };
}

// ── Testnet $ITX faucet (multi-token §N) ─────────────────────────────────────────────────────
//
// SECURITY CONTRACT. `POST /api/faucet` is UNAUTHENTICATED and moves REAL escrowed value: the
// faucet member holds an in-channel balance backed by one ERC-20 deposit made on L1 and imported
// once. It therefore cannot MINT (every dripped balance stays covered by
// `channel_fund.amounts[t]` and stays claimable) — the realistic attack is DRAINING it. Defences:
//   1. OFF BY DEFAULT — live only with FAUCET_ENABLED=1 + FAUCET_SLOT + a NON-ZERO
//      ITX_TOKEN_INDEX; anything missing/malformed leaves it disabled and POST answers 404.
//   2. NOTHING FROM THE REQUEST BUT THE RECIPIENT SLOT — amount, token and limits are config, and
//      the slot is checked against the CHANNEL'S OWN SIGNED membership + registry.
//   3. ONE DRIP PER SLOT FOR EVER, plus a per-channel cap and a cooldown.
//   4. RESERVE BEFORE TRANSFER — a crash mid-transfer costs a drip, it never pays one twice.
// DEPLOYMENT INVARIANT: exactly ONE relay process per channel directory — `withLock` is in-process
// JS state, not an flock (see the EC2 twin for the full note).
// Dev twin of the same block in wallet-relay-ec2.js; both share ONE implementation
// (node/common/faucet-policy.js) so the policy cannot drift between them. If the module cannot be
// loaded the faucet stays DISABLED — it is never re-implemented inline.
let faucetPolicy = null;
(function loadFaucetPolicy() {
  const candidates = [
    process.env.FAUCET_POLICY_MODULE,
    path.join(REPO, 'node', 'common', 'faucet-policy.js'),
    path.join(ROOT, 'faucet-policy.js'),
  ].filter(Boolean);
  for (const c of candidates) {
    try { if (fs.existsSync(c)) { faucetPolicy = require(c); return; } } catch (e) { /* try next */ }
  }
})();
const FAUCET = faucetPolicy
  ? faucetPolicy.faucetConfig(process.env)
  : { enabled: false, reason: 'faucet-policy module not found' };
if (FAUCET.enabled) {
  console.log(`faucet ENABLED: slot ${FAUCET.faucetSlot} drips ${FAUCET.dripAmount} of base token ${FAUCET.tokenIndex} (channel cap ${FAUCET.channelCap}, cooldown ${FAUCET.cooldownMs}ms)`);
} else if (String(process.env.FAUCET_ENABLED || '') === '1') {
  console.warn(`⚠ faucet requested but DISABLED: ${FAUCET.reason}`);
}

const FAUCET_FILE = 'faucet_state.json';
/**
 * Read the per-channel faucet ledger. THROWS on a corrupt file (fail closed — see the module).
 *
 * SECURITY: only a MISSING file is an absent ledger. A file that parses to `null` or to any
 * non-object is CORRUPTION and must not be read as "nobody has drunk yet" — that would re-open
 * the faucet to every slot already recorded. Deliberately unlike the sibling `readTickets`, which
 * swallows errors: tickets are display state, this is the drain guard.
 */
function readFaucetState(ch) {
  const p = wc(ch, FAUCET_FILE);
  if (!fs.existsSync(p)) return faucetPolicy.emptyState();
  const parsed = JSON.parse(fs.readFileSync(p, 'utf8'));
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`faucet ledger ${p} is corrupt (not a JSON object) — refusing to start from empty`);
  }
  return faucetPolicy.normalizeState(parsed);
}
/**
 * Persist the ledger ATOMICALLY: temp file + rename (same crash-safety pattern as
 * node/common/store.js). A bare writeFileSync that is interrupted mid-write leaves a truncated
 * ledger, which `readFaucetState` correctly refuses — safe, but it bricks that channel's faucet
 * until an operator intervenes. Rename on the same filesystem is atomic, so a reader ever only
 * sees the whole old file or the whole new one.
 */
function writeFaucetState(ch, st) {
  const p = wc(ch, FAUCET_FILE);
  const tmp = p + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(st, null, 2));
  fs.renameSync(tmp, p);
}
/**
 * The LOCAL position of the faucet's base token in THIS channel, from the channel's own COSIGNED
 * registry (`channelTokens` reads the signed snapshot) — never the tokens.json manifest, whose
 * display metadata carries zero authority.
 */
function faucetLocalTokenSlot(ch) {
  const t = channelTokens(ch).tokens.find((x) => x.tokenIndex === FAUCET.tokenIndex);
  return t ? t.tokenSlot : null;
}
/** `member_count + delegate_count` from the SIGNED snapshot — the only authority on who exists. */
function activeSlotCount(ch) {
  const snap = JSON.parse(fs.readFileSync(wc(ch, 'channel_snapshot.json'), 'utf8'));
  const st = (snap && (snap.state || snap.State)) || {};
  const bs = st.balanceState || st.balance_state || {};
  const mc = bs.memberCount != null ? bs.memberCount : bs.member_count;
  const dc = bs.delegateCount != null ? bs.delegateCount : bs.delegate_count;
  return Number.isInteger(mc) && Number.isInteger(dc) ? mc + dc : null;
}

const app = express();
// Replica bundles carry the sealed live snapshot (up to hundreds of MB): parsed with their own
// limit, registered BEFORE the general JSON parser so its 64 MB cap does not reject them.
// The body is read only for a peer: without the cluster, or without the header MAC under the
// cluster secret, the request is answered before the 1 GB parser sees a byte of it.
app.post('/api/cluster/live-replica', (req, res, next) => {
  if (!cluster) return res.status(404).json({ error: 'cluster co-signing is not enabled on this relay' });
  if (!liveReplica.gateOpen(req.get('x-intmax-replica-gate'))) return res.status(403).json({ error: 'not a cluster peer' });
  next();
}, express.json({ limit: '1gb' }), (req, res) => {
  try { res.json(liveReplica.receive(req.body, req.get('x-intmax-replica-signature'))); }
  catch (e) { res.status(e.status || 500).json({ error: String(e.message || e) }); }
});
app.get('/api/cluster/replica-status', (req, res) => {
  res.json({ enabled: liveReplica.enabled(), configured: liveReplica.configured(), root: liveReplica.REPLICA_ROOT, held: liveReplica.held() });
});
app.use(express.json({ limit: '64mb' }));
app.use((err, req, res, next) => {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'invalid JSON: ' + err.message });
  next(err);
});
// H5-11: Content-Security-Policy, nosniff, no framing (hosting/wallet/security-headers.js).
app.use(require('./security-headers').securityHeaders(() => PUBLIC_DIR || ROOT));
// Cross-origin isolation (SharedArrayBuffer) + correct wasm mime.
app.use((req, res, next) => {
  res.setHeader('Cross-Origin-Embedder-Policy', 'require-corp');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  if (req.path.endsWith('.wasm')) res.setHeader('Content-Type', 'application/wasm');
  // Dev: never let the browser cache the wallet HTML/JS/wasm — a stale cached wasm silently runs
  // old code (e.g. a pre-migration build), so always serve fresh.
  res.setHeader('Cache-Control', 'no-store');
  next();
});

// Which channels the relay is serving (the browser lists/validates against this).
app.get('/api/channels', (req, res) => res.json({
  channels: CHANNELS,
  availableForJoin: CHANNELS.filter(ch => !fs.existsSync(wc(ch, 'cli_state.json'))),
}));

// Step 1 (delegate demo): browser sends its DELEGATE genesis contribution → CLI builds the channel
// with 3 co-signing members + the browser delegate, the 3 members sign the genesis, and the CLI
// returns the FULLY-SIGNED snapshot for the browser to import directly (the delegate does NOT sign
// the genesis). CREATE-OR-JOIN: the first browser creates channel N; each later browser JOINS the
// SAME channel N as a distinct delegate. cli_state.json is reset only on relay startup.
// While a channel is HALTED (cluster protocol), every mutating route answers 503 — except the
// close/settle/withdraw family, which is exactly what a halted channel is allowed to do.
const HALT_EXEMPT = new Set(['/api/close', '/api/settle', '/api/withdraw', '/api/deploy-settlement', '/api/cancel-close', '/api/claim', '/api/exit-kit/install']);
app.use((req, res, next) => {
  if (!cluster || req.method !== 'POST' || req.path.startsWith('/api/cluster/') || HALT_EXEMPT.has(req.path) || req.path.startsWith('/api/browser-claim/')) return next();
  let ch;
  try { ch = reqChannel(req); } catch (e) { return next(); } // the route reports the bad channel itself
  const h = cluster.halted(ch);
  if (h) return res.status(503).json({ error: `channel ${reqChannel(req)} is HALTED since ${new Date(h.since).toISOString()}: cosigner slots ${JSON.stringify(h.missing)} did not sign round ${h.nextDigest}`, halted: h });
  return next();
});

// Cluster peer endpoints (bodies carry `channel`). Only meaningful with INTMAX_CLUSTER_*.
const clusterRoute = (handler) => (req, res) => {
  if (!cluster) return res.status(404).json({ error: 'cluster co-signing is not enabled on this relay' });
  if (!CLUSTER_SECRET) return res.status(503).json({ error: 'INTMAX_CLUSTER_SECRET is unset on this host' });
  // The parsed body re-serializes to the sender's exact text (JSON.stringify of a parsed JSON value).
  const timestamp = String(req.get('x-intmax-cluster-timestamp') || '');
  const given = Buffer.from(String(req.get('x-intmax-cluster-signature') || ''), 'utf8');
  const expected = Buffer.from(clusterMac(req.path, timestamp, JSON.stringify(req.body || {})), 'utf8');
  if (!/^\d{1,16}$/.test(timestamp) || Math.abs(Date.now() - Number(timestamp)) > CLUSTER_MAX_SKEW_MS
      || given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    return res.status(403).json({ error: 'cluster peer signature missing, stale or wrong' });
  }
  Promise.resolve().then(() => handler(req.body || {})).then(
    (out) => res.json(out),
    (e) => { console.error(e.stderr ? String(e.stderr) : (e.message || e)); res.status(e.halted ? 503 : 500).json({ error: String(e.stderr || e.message || e) }); },
  );
};
app.post('/api/cluster/cosign', clusterRoute((b) => cluster.onCosign(b)));
app.post('/api/cluster/propose', clusterRoute((b) => cluster.onPropose(b)));
app.post('/api/cluster/signature', clusterRoute((b) => cluster.onSignature(b)));
app.post('/api/cluster/missing', clusterRoute((b) => cluster.onMissing(b)));
app.post('/api/cluster/halt', clusterRoute((b) => cluster.onHalt(b)));
app.get('/api/cluster/status', (req, res) => {
  if (!cluster) return res.json({ enabled: false });
  res.json({ enabled: true, ...cluster.status(reqChannel(req)), constants: cluster.constants });
});

// `init` is create OR join. A delegate JOIN advances the signed head (a new zero-balance delegate
// at the boundary, H2=0, epoch+1) while leaving every asset cursor untouched. That new head must be
// propagated to the daemon's THREE durable stores or the channel is left inconsistent: a later
// deposit import fails "proposed record differs from the pinned channel record" / "settle chain
// differs", and a refresh/send fails "SIGNER-INDEPENDENT EXIT REQUIRED: predecessor has no exit-kit
// receipt". It follows whenever the live balance already holds a bound N-of-N head. That is NOT a
// matter of applied transitions: an empty genesis (every public-chain channel, bootstrapped by
// bootstrap-real-chain.js, and every devnet channel after the first) is bound before any
// transition, and gating on `appliedTransitionCount > 0` left its joins unpropagated. Only a
// funded genesis still awaiting adoption has no bound head; the first import's adoption binds it.
async function followJoinedHead(ch, snapshot) {
  const st = await producer.liveStatus(ch);
  if (!st.signedHeadDigest || st.awaitingChannelBinding) return false;
  const bound = String(st.signedHeadDigest).toLowerCase() === String(snapshot.state.digest).toLowerCase();
  // An idempotent re-join of the bound head only completes a propagation a crash interrupted.
  if (bound && JSON.parse(fs.readFileSync(wc(ch, 'cli_state.json'), 'utf8')).signer_exit_kit_receipt
      && !(await registeredRecordBehind(ch, snapshot))) return false;
  if (!bound) await producer.liveBindSnapshot(ch, snapshot); // live balance follows (delegate-add gate)
  await flushPublishedHead(ch);                              // producer public head follows
  await adoptJoinedRecord(ch, snapshot);                     // producer registered record follows
  await installHeadExitKit(ch);                              // exit-kit receipt for the new head
  return true;
}

// The producer verifies every block of a channel against its REGISTERED record, and an
// inter-channel debit must carry exactly that record. A delegate join changes the record, so the
// registered one must follow the committed joined head, or the channel can never send across
// channels again ("debit payload record differs from the producer's registered channel record").
async function registeredRecordBehind(ch, snapshot) {
  const status = await producer.status();
  const registered = (status.registeredRecords || []).find(r => Number(r.channelId) === Number(ch));
  return !!registered && Number(registered.delegateCount) < Number(snapshot.record.delegateCount);
}
async function adoptJoinedRecord(ch, snapshot) {
  if (await registeredRecordBehind(ch, snapshot)) await producer.adoptDelegateJoin(snapshot.record, snapshot.state);
}

// J1-05: a join must prove control of the L1 exit address it names (`joinProof`: a personal_sign
// by `recipient`, node/common/wallet-join-identity.js). Required off the devnet; INTMAX_JOIN_PROOF
// =0 / =1 overrides the default in either direction. The signed text names the site the wallet
// page was served from: RELAY_PUBLIC_HOST (host[:port]) pins it; unset, the request's own Host
// header is used, which a direct caller chooses, so a public deployment should set it.
const joinProofRequired = () => (process.env.INTMAX_JOIN_PROOF === '0' || process.env.INTMAX_JOIN_PROOF === '1'
  ? process.env.INTMAX_JOIN_PROOF === '1' : !isDevnet());
app.post('/api/init', (req, res) => {
  const ch = reqChannel(req);
  withLock(ch, async () => {
    // The proof travels beside the contribution and is never handed to the CLI.
    const { joinProof, ...contribution } = req.body || {};
    if (joinProofRequired()) {
      require('../../node/common/wallet-join-identity').assertJoinProof({ chainId: relayChainId(), rollup: rollupOf(ch), channel: ch,
        site: process.env.RELAY_PUBLIC_HOST || req.get('host') }, contribution, joinProof);
    }
    fs.mkdirSync(chDir(ch), { recursive: true });
    const stateFile = wc(ch, 'cli_state.json');
    if (fs.existsSync(stateFile)) {
      const existing = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
      require('../../node/common/wallet-join-identity').assertJoinIdentity(existing.snapshot, contribution, !!(existing.settlement_binding && existing.settlement_binding.status === 'prepared'));
    }
    fs.writeFileSync(wc(ch, 'contribution.json'), JSON.stringify(contribution));
    cli(ch, ['init', 'contribution.json', 'channel_snapshot.json']);
    const snapshot = JSON.parse(fs.readFileSync(wc(ch, 'channel_snapshot.json'), 'utf8'));
    require('../../api/lib/cli').ensureSettlement(ch);
    if (producer.liveSnapshotExists(ch)) {
      await followJoinedHead(ch, snapshot);
    } else {
      // An EMPTY-genesis channel (`setup-backing` with SETUP_BACKING_EMPTY_GENESIS — every local
      // channel after the first, see bootstrapBacking) has no backing deposit to adopt, so the
      // durable live-balance spine starts HERE, exactly as `api/routes/channel-init.js` does:
      // create the balance on the channel's base account, bind the signed genesis (an empty proof
      // matches it) and register the channel. A funded genesis is adopted lazily by the first
      // import instead (`ensureLiveBackingAdopted`).
      const backing = JSON.parse(fs.readFileSync(wc(ch, 'channel_backing.json'), 'utf8'));
      if (!backing.deposit_tx) {
        const accountSalt = backing.base_private_state && backing.base_private_state.salt;
        if (accountSalt) await producer.liveInitWithAccountSalt(ch, accountSalt);
        else await producer.liveInit(ch);
        await producer.liveBindSnapshot(ch, snapshot);
        await require('../../api/lib/live-registration').ensureLiveRegistration(ch, snapshot);
        // The empty genesis is a signed head like any other: without its signer-independent
        // exit-kit receipt the co-signer refuses the channel's FIRST inter-channel credit
        // ("destination signer exit-kit verification: ... no signer exit-kit receipt is installed").
        await installHeadExitKit(ch);
      }
    }
    // Optional operator-provisioned tokens use the same real exit-kit/signing pipeline as
    // the authenticated API. Never derive registry identities from browser input or labels.
    const initialTokens = (process.env.INTMAX_INITIAL_TOKEN_INDICES || '').split(',').filter(Boolean).map(Number);
    if (initialTokens.some(t => !Number.isInteger(t) || t < 1 || t > 0xffffffff)) throw new Error('invalid initial token indices');
    if (initialTokens.length) {
      const registry = TOKEN_REGISTRIES[ch];
      if (!registry) throw new Error('initial tokens require a chain-verified token manifest');
      await registry.verifyAgainstChain(RPC, rollupOf(ch), { logger: console });
      await require('../../api/lib/deposit-pipeline').ensureLiveBackingAdopted(ch);
      await flushPublishedHead(ch);
      await installHeadExitKit(ch);
      for (const tokenIndex of initialTokens) {
        if (!registry.metadataFor(tokenIndex).verified) throw new Error('initial token is not chain-verified');
        if (channelTokens(ch).tokens.some(t => t.tokenIndex === tokenIndex)) continue;
        await cliWithPreparedExitKit(ch, ['register-token', String(tokenIndex), 'token_register_cosigned.json']);
        const registered = JSON.parse(fs.readFileSync(wc(ch, 'channel_snapshot.json'), 'utf8'));
        await require('../../api/lib/producer-head').publishOffchainSnapshot(ch, registered.state);
        // Replace the pre-sign envelope with the actual N-of-N signed head archive.
        await installHeadExitKit(ch);
      }
    }
    const joinerPkG = contribution.pkG;
    if (!PK_G_RE.test(String(joinerPkG))) throw new Error('contribution pkG must be 0x + 64 hex chars');
    res.type('json').send(slotViewText(ch, { pkG: String(joinerPkG) }));
  }).catch((e) => {
    const detail = fullCliError(e);
    console.error(detail);
    // Forge traces contain thousands of lines. Keep the actual final diagnosis visible,
    // with the complete trace retained in the operator log instead of flooding the wallet.
    const diagnosis = detail.split('\n').filter(line => /^(?:error:|Error: script failed:)/i.test(line.trim())).pop();
    const message = diagnosis || detail;
    res.status(e.status === 409 || e.status === 403 ? e.status : 500).json({ code: e.code || 'JOIN_FAILED', error: message.length > 1200
      ? message.slice(0, 1200) + '… (full details in relay log)' : message });
  });
});

// Latest fully-signed channel snapshot — browsers re-import this before sending so they pick up any
// newly-joined delegates (and the current head).
// ---- SLIM DOWNLINK: state deltas for /api/snapshot ------------------------------------------
// The uplink is already slim (detail2 §M-1, SlimSendPayload). The DOWNLINK was not: after every
// send the browser re-downloaded the whole ~1.6MB snapshot just to hand `snapshot.state` to
// `wallet_finalize`. Most of those bytes are things the client already holds byte-for-byte.
//
// Measured on the live ch7 snapshot (5 active slots, 2 tokens), UNCOMPRESSED bytes of JSON. The
// route is behind `compression`, so what actually crosses the wire is ~1/3 of these figures and the
// saving must be judged gzipped: measured end-to-end, 560,996 B full vs ~360,804 B for a two-row
// send delta (-37%). `fmtKB` in the browser log prints the DECOMPRESSED length, so it reads high.
// Measured, bytes of JSON:
//     members              214,899   NEVER used by finalize (it keeps its own verified copy)
//     record                70,974   likewise
//     state.memberSignatures 833,416 fresh every transition — MUST be sent
//     state...encBalances   342,607  only the rows the tx touched actually change
//     state...regevPkDigests 70,657  changes only on join
//     state...recipients     46,081  changes only on join
//
// SIGNATURE SIZE UPDATE (falcon-sig Phase 4). Those 833,416 bytes were 3 co-signers x a ~76 KB
// plonky2 proof-as-signature. A co-signature is now a 1,690-byte native Falcon-512 blob
// (666 B signature + the 1,024 B public polynomial the verifier needs), i.e. ~5 KB of JSON for
// the whole set instead of ~833 KB — a ~165x drop, and the signature set stops being the
// dominant term. Every other row above is unchanged, so `encBalances` is now what the delta is
// actually saving. The optimization remains CORRECT and still worth keeping (encBalances alone
// is ~343 KB and grows with slots x tokens); it is simply no longer load-bearing for the
// signature blob. Nothing about the security argument below depends on any of these sizes.
//
// So a delta sends `state` minus {encBalances, regevPkDigests, recipients}, plus ONLY the changed
// encBalances rows, and names the rest as "carry these from your base".
//
// SECURITY. This is a TRANSPORT optimization with no trust component. The client rebuilds the full
// state and hands it to `wallet_finalize` UNCHANGED, which calls `verify_snapshot` →
// `verify_all_signatures` (src/wallet_core.rs:856): that RECOMPUTES `ChannelState::signing_digest()`
// over the reconstructed state and rejects unless it equals `state.digest`, then verifies every
// cosigner's real signature against the RECOMPUTED digest. `encBalances`, `regevPkDigests`,
// `recipients` and `pendingAdds` are all bound into that digest through `balance_state.h1()`'s
// slot-tree root (src/common/balance_state.rs:537). A delta that misdescribes ANY carried byte
// therefore produces a state whose recomputed digest differs from what the members signed, and
// finalize FAILS. The relay cannot use a delta to get a state accepted that it could not have got
// accepted by sending it in full.
//
// `carryHash` below is NOT that security gate — it is a cheap liveness/diagnosability gate, so a
// stale base turns into a clean full re-fetch instead of a confusing signature failure.
const DELTA_FORMAT = 1;
// Fields the client is told to carry from its base. Order is part of the hashed material.
const DELTA_CARRY_FIELDS = ['regevPkDigests', 'recipients'];
// How many recent heads stay eligible as a delta base, per channel. In-memory only: a relay
// restart just means the next request falls back to a full snapshot (correct, only slower).
const DELTA_HISTORY = 8;
const _deltaIdx = {}; // ch -> [fingerprint, ...] oldest first

const sha256hex = (s) => crypto.createHash('sha256').update(s).digest('hex');

// The exact string whose hash `carryHash` commits to: the carry FIELDS, plus the encBalances rows
// the delta declares unchanged, in the order they are listed. Hashing the carried ROWS is what
// makes "these rows are byte-identical" a CHECKED claim rather than a promise -- the relay hashes
// the HEAD's rows at those indices, the client hashes ITS BASE's, so a relay that mislabels a
// changed row as unchanged produces a mismatch and the client re-fetches in full. (Soundness does
// not rest on this: a mislabelled row would also fail the digest recomputation in
// verify_all_signatures. This turns that late, confusing failure into a clean early fallback.)
// Both sides stringify values parsed from the SAME relay-produced JSON bytes, so key order and
// number formatting round-trip identically.
function deltaCarryMaterial(bs, carryFields, unchangedRows) {
  const rows = Array.isArray(bs && bs.encBalances) ? bs.encBalances : [];
  return JSON.stringify([
    carryFields.map((f) => ((bs && bs[f]) !== undefined ? bs[f] : null)),
    unchangedRows.map((i) => (rows[i] !== undefined ? rows[i] : null)),
  ]);
}

// Per-row / per-carry-field content hashes of one state. Cheap (~1ms over ~460KB of balanceState).
function fingerprintState(st) {
  const bs = (st && st.balanceState) || {};
  const rows = Array.isArray(bs.encBalances) ? bs.encBalances : [];
  return {
    digest: st && st.digest,
    stateVersion: bs.stateVersion,
    memberCount: bs.memberCount,
    delegateCount: bs.delegateCount,
    rowCount: rows.length,
    rowHashes: rows.map((r) => sha256hex(JSON.stringify(r))),
    // Carry-FIELDS only: used to notice a join/field change between base and head. The response's
    // `carryHash` is a different, wider commitment (fields + the carried rows).
    carryFieldsHash: sha256hex(deltaCarryMaterial(bs, DELTA_CARRY_FIELDS, [])),
  };
}
// PERF, OPEN: fingerprinting is O(state) — it JSON.stringify+SHA-256s every balance row. Measured
// at ~1.4ms for 5 slots, but the 1024-slot target puts it near ~150ms of BLOCKING event-loop time
// per GET, on the same single thread that serves /api/cosign2. It runs on every snapshot request,
// including repeat GETs of an unchanged state.
//
// The obvious memo — key the cache on `st.digest` — was tried and REVERTED. It makes the structural
// checks below (memberCount/delegateCount, carryFieldsHash, per-row hashes) inherit their integrity
// from the digest field instead of computing them locally. That holds for the real
// `ChannelState::signing_digest()`, which covers every field, but it converts a check that works
// unconditionally into one that works because of a cryptographic property elsewhere — and it made
// the membership-change and carry-change fallback tests pass vacuously. If this needs to be fast
// before the 1024-slot cutover, key the cache on the SNAPSHOT FILE's (mtimeMs, size) instead: that
// is a local fact about bytes on disk and assumes nothing about the digest.
function fingerprintCached(ch, st) {
  const fp = fingerprintState(st || {});
  recordFingerprint(ch, fp);
  return fp;
}
function recordFingerprint(ch, fp) {
  if (!fp || typeof fp.digest !== 'string' || !Number.isInteger(fp.stateVersion)) return;
  const list = (_deltaIdx[ch] = _deltaIdx[ch] || []);
  if (list.some((e) => e.digest === fp.digest)) return;
  list.push(fp);
  while (list.length > DELTA_HISTORY) list.shift();
}
function findFingerprint(ch, digest, stateVersion) {
  return (_deltaIdx[ch] || []).find(
    (e) => e.digest === digest && e.stateVersion === stateVersion) || null;
}

// Build the delta response, or null when the client's base cannot be reconciled (caller then sends
// the FULL snapshot — correctness first, bandwidth second).
function buildStateDelta(ch, snap, sinceVersion, sinceDigest) {
  const st = snap && snap.state;
  if (!st || !st.balanceState) return { fallback: 'no-state' };
  const head = fingerprintCached(ch, st); // also indexes it, so the NEXT request can use it as a base
  if (!Number.isInteger(sinceVersion) || typeof sinceDigest !== 'string' || !sinceDigest) {
    return { fallback: 'bad-since' };
  }
  const base = findFingerprint(ch, sinceDigest, sinceVersion);
  if (!base) return { fallback: 'unknown-base' };
  // Client already holds the head — tell it so in ~100 bytes instead of resending 1.6MB. Its
  // retry loop is waiting for the head to advance past the co-sign ACK's version.
  if (base.digest === head.digest) {
    return { body: { deltaFormat: DELTA_FORMAT, unchanged: true, head: { stateVersion: head.stateVersion, digest: head.digest } } };
  }
  // A join changes the slot layout: every carried index would mean a different participant.
  if (base.memberCount !== head.memberCount || base.delegateCount !== head.delegateCount) {
    return { fallback: 'membership-changed' };
  }
  if (base.carryFieldsHash !== head.carryFieldsHash) return { fallback: 'carry-changed' };

  const changedRows = {};
  const unchangedRows = [];
  for (let i = 0; i < head.rowCount; i++) {
    if (i < base.rowCount && base.rowHashes[i] === head.rowHashes[i]) unchangedRows.push(i);
    else changedRows[String(i)] = st.balanceState.encBalances[i];
  }
  if (!unchangedRows.length) return { fallback: 'all-rows-changed' };

  // Shallow clones — the on-disk snapshot object is never mutated.
  const bs = { ...st.balanceState };
  delete bs.encBalances;
  for (const f of DELTA_CARRY_FIELDS) delete bs[f];
  return {
    body: {
      deltaFormat: DELTA_FORMAT,
      channel: ch,
      base: { stateVersion: sinceVersion, digest: sinceDigest },
      head: { stateVersion: head.stateVersion, digest: head.digest },
      rowCount: head.rowCount,
      changedRows,
      unchangedRows,
      carry: DELTA_CARRY_FIELDS,
      carryHash: sha256hex(deltaCarryMaterial(st.balanceState, DELTA_CARRY_FIELDS, unchangedRows)),
      state: { ...st, balanceState: bs },
    },
  };
}

app.get('/api/snapshot', (req, res) => {
  let ch, snap;
  try {
    ch = reqChannel(req);
    snap = JSON.parse(fs.readFileSync(wc(ch, 'channel_snapshot.json'), 'utf8'));
  } catch (e) {
    if (e && e.status) return sendRouteError(res, e); // unknown channel is a 400, not "no channel yet"
    return res.status(404).json({ error: 'no channel yet' });
  }
  // No `since`/`sinceDigest` -> byte-identical to the pre-delta response, so OLD CLIENTS (and every
  // non-send call site) are untouched. The head is still fingerprinted, so this snapshot can serve
  // as the base of the client's NEXT delta request.
  const since = req.query && req.query.since;
  const sinceDigest = req.query && req.query.sinceDigest;
  if (since === undefined || sinceDigest === undefined) {
    try { fingerprintCached(ch, snap.state); } catch (e) { /* never fail a snapshot read over the index */ }
    return res.json(snap);
  }
  const out = buildStateDelta(ch, snap, parseInt(String(since), 10), String(sinceDigest));
  if (out.body) return res.json(out.body);
  res.setHeader('X-Delta-Fallback', out.fallback);   // observability only; the body is the full snapshot
  res.json(snap);
});

// GET /api/view?channel=N&pkG=0x..  (or &slot=S): the signed head's view of one slot. This is the
// only head a delegate wallet imports.
app.get('/api/view', (req, res) => {
  try {
    const ch = reqChannel(req);
    const pkG = requesterPkG(req);
    const slotRaw = req.query && req.query.slot;
    if (!pkG && !/^\d{1,7}$/.test(String(slotRaw ?? ''))) {
      throw Object.assign(new Error('name the slot: pkG=0x.. or slot=N'), { status: 400 });
    }
    if (!fs.existsSync(wc(ch, 'channel_snapshot.json'))) return res.status(404).json({ error: 'no channel yet' });
    res.type('json').send(slotViewText(ch, pkG ? { pkG } : { slot: Number(slotRaw) }));
  } catch (e) { sendRouteError(res, e); }
});

// GET /api/credit-evidence?channel=N&slot=S&need=<tokenSlot>:<cell digest>:<count>[:<from>]
// What this host verified when it signed the transitions that led to that cell of slot S: the
// proofs of its credits and of the slot holder's own debits (hosting/wallet/credit-evidence.js
// says how far back). A delegate wallet adopts a head only after re-verifying them
// (src/slot_view.rs `VerifiedHead::advance`), so they are served next to the slot view; a wallet
// restored from its seed alone rebuilds its account of the slot from them. 404: this host does
// not hold a required record; the wallet keeps its last verified head.
app.get('/api/credit-evidence', (req, res) => {
  try {
    const ch = reqChannel(req);
    const slotRaw = req.query && req.query.slot;
    if (!/^\d{1,7}$/.test(String(slotRaw ?? ''))) throw Object.assign(new Error('slot must be a decimal integer'), { status: 400 });
    res.type('json').send(creditEvidence.readCreditEvidence(chDir(ch), Number(slotRaw), req.query.need));
  } catch (e) { sendRouteError(res, e); }
});

// GET /api/member?channel=N&slot=S: one slot's public participant record {slot, pkG, pkB, regevPk}
// — what a sender needs to address a recipient without holding the member list.
app.get('/api/member', (req, res) => {
  try {
    const ch = reqChannel(req);
    const slotRaw = req.query && req.query.slot;
    if (!/^\d{1,7}$/.test(String(slotRaw ?? ''))) throw Object.assign(new Error('slot must be a decimal integer'), { status: 400 });
    if (!fs.existsSync(wc(ch, 'channel_snapshot.json'))) return res.status(404).json({ error: 'no channel yet' });
    res.type('json').send(cliProjection(ch, 'member-info', ['--slot', String(Number(slotRaw))], 'm' + Number(slotRaw)));
  } catch (e) { sendRouteError(res, e); }
});

// GET /api/poll?channel=N&since=<stateVersion>
// Cheap change-check for the browser's balance poller. Reads the channel state_version WITHOUT any
// decryption/proving and returns the full snapshot ONLY if the channel advanced past `since` (a
// deposit/send/receive changed balances); otherwise 204 (no body). The browser then re-decrypts
// ONLY when a snapshot comes back. Deliberately NOT withLock: a poll must never queue behind a
// minutes-long proving CLI call, and a transient read during a CLI write just returns 204 (the next
// tick succeeds). Any balance change bumps state_version, so `since === current` ⇒ balance unchanged.
app.get('/api/poll', (req, res) => {
  const ch = reqChannel(req);
  const since = parseInt((req.query && req.query.since) || '', 10);
  let snap;
  try {
    snap = JSON.parse(fs.readFileSync(wc(ch, 'channel_snapshot.json'), 'utf8'));
  } catch (e) {
    return res.status(204).end(); // no channel yet / mid-write → treat as "no change"
  }
  const st = snap && (snap.state || snap.State) || {};
  const bs = st.balanceState || st.balance_state || {};
  const sv = (bs.stateVersion != null) ? bs.stateVersion : bs.state_version;
  if (Number.isInteger(since) && sv === since) return res.status(204).end();
  // The balance poller adopts this snapshot as the wallet's verified head, so it is the base the
  // NEXT send will ask a delta against. Without indexing it here, any channel activity between two
  // of a user's own sends leaves the client holding a head the relay cannot recognise
  // (`unknown-base`) and the send pays a full download -- i.e. on a live channel the delta would
  // almost never fire. Cheap: fingerprintCached re-uses the index when the digest is already known.
  res.json(headAck(st));
});

// The channel's REAL Intmax deposit backing (detail2 §F-1): { fund, settledTxChain,
// intmaxStateRoot } produced once by `setup-backing`. The browser shows this so the user can see the
// channel is genuinely backed by a deposited Intmax balance (not a self-minted number).
app.get('/api/backing', (req, res) => {
  try {
    const ch = reqChannel(req);
    res.json(publicBacking(JSON.parse(fs.readFileSync(wc(ch, 'channel_backing.json'), 'utf8'))));
  } catch (e) { res.status(404).json({ error: 'no deposit backing yet' }); }
});

app.get('/api/base-head', (req, res) => {
  const ch = reqChannel(req);
  // Serve the daemon's LIVE base cursor (not the frozen setup-time channel_backing.json): an
  // inter-channel/burn/withdrawal debit MUST be built at the authoritative nonce the co-sign will
  // enforce, or it is debited-then-stranded. The relay now has daemon access, so it can. On any
  // daemon error, 409 rather than fall back to the frozen file (that fallback is the strand bug).
  producer.liveBaseHead(ch).then((live) => {
    const nonce = live && live.baseNonce;
    if (!Number.isInteger(nonce) || nonce < 0 || nonce > 0xffffffff) {
      throw new Error('live base nonce is unavailable from the producer');
    }
    res.json({ schemaVersion: 1, nonce, settledTxChain: (live && live.settledTxChain) ?? null, source: 'liveBaseHead' });
  }).catch((e) => { res.status(409).json({ error: String(e.message || e) }); });
});

// GET /api/tokens?channel=N — per-token channel view + VERIFIED display metadata (§N).
// symbol/name/decimals are non-null ONLY when `verified` is true; `address` may be reported while
// unverified, a NAME may not. 404 while the channel has no snapshot (matches /api/snapshot).
app.get('/api/tokens', (req, res) => {
  try { res.json(channelTokens(reqChannel(req))); }
  catch (e) { res.status(404).json({ error: 'no channel yet' }); }
});

// (Legacy member-mode genesis co-signing — unused by the delegate demo, where the browser does not
// sign the genesis. Kept for the member-mode wallet.)
app.post('/api/add-genesis-sig', (req, res) => {
  let ch;
  try { ch = reqChannel(req); } catch (e) { return sendRouteError(res, e); }
  withLock(ch, () => {
    fs.writeFileSync(wc(ch, 'browser_sig.json'), JSON.stringify(req.body));
    cli(ch, ['add-genesis-sig', 'browser_sig.json', 'channel_snapshot.json']);
    res.json(JSON.parse(fs.readFileSync(wc(ch, 'channel_snapshot.json'), 'utf8')));
  }).catch((e) => sendRouteError(res, e));
});

// Step 3: browser sends a transfer payload → CLI co-signs (other members) → returns the
// fully-signed next state for the browser to finalize.
//
// detail2 §M-7: payloads are coalesced into a per-channel window (BATCH_WINDOW_MS, cap
// BATCH_WINDOW_MAX) and the channel co-signs ONE state transition per window via `cosign-batch`.
// K = 1 windows take the exact legacy solo path. Stale-anchored payloads are rejected per-tx
// (409, client re-signs); a rejected batch replays sequentially so one bad tx cannot DoS its
// window. All K waiters of a batch window receive the same fully-signed batch state.
const BATCH_WINDOW_MS = Math.max(1, parseInt(process.env.BATCH_WINDOW_MS || '1000', 10) || 1000);
// Cluster mode co-signs one proposal per round (cosign-partial / cosign-merge have no batch form
// yet), so the window cap is forced to 1 there.
const BATCH_WINDOW_MAX = cluster ? 1 : Math.max(1, Math.min(1024, parseInt(process.env.BATCH_WINDOW_MAX || '200', 10) || 200));

function drainCosignWindow(ch, entries) {
  return withLock(ch, async () => {
    const accepted = [], rejected = new Set();
    for (const en of entries) {
      try {
        const prior = sendReceipts.accepted(chDir(ch), sendReceipts.fatId(en.payload));
        if (prior) accepted.push({en,prior});
      } catch (error) { rejected.add(en); en.reject(error); }
    }
    if (accepted.length) {
      await flushPublishedHead(ch);
      for (const {en,prior} of accepted) en.resolve(prior);
    }
    entries = entries.filter(en => !rejected.has(en) && !accepted.some(x => x.en === en));
    if (!entries.length) return;
    const snap = JSON.parse(fs.readFileSync(wc(ch, 'channel_snapshot.json'), 'utf8'));
    // Lost-response retry of an exact solo transition. Reconcile its committed head before
    // answering; never re-sign against a later head merely because the browser retried.
    const replayed = entries.filter(en => /^0x0{64}$/i.test(String(snap.state.h2Tag))
      && en.payload?.proposedNextState?.digest === snap.state.digest
      && en.payload.proposedNextState.channelId === snap.state.channelId);
    if (replayed.length) {
      await flushPublishedHead(ch);
      for (const en of replayed) en.resolve(snap.state);
    }
    const { fresh, stale } = partitionByAnchor(entries.filter(en => !replayed.includes(en)), snap.state.digest);
    for (const en of stale) {
      const err = new Error('staleAnchor: payload does not extend the current head — re-sign against the latest snapshot');
      err.staleAnchor = true;
      en.reject(err);
    }
    if (fresh.length === 0) return;
    // Every co-signed in-channel head is bound to the resident live balance and synced to the
    // producer head at once (`flushPublishedHead`): the live service refuses a bind that skips a
    // version, so two sends before the next deposit import used to leave the channel
    // unimportable ("ordinary signed head skips, forks, rolls back, or changes close era").
    const soloOne = async (en) => {
      try {
        fs.writeFileSync(wc(ch, 'payload.json'), JSON.stringify(en.payload));
        cli(ch, ['cosign', 'payload.json', 'cosigned.json']);
        await flushPublishedHead(ch);
        en.resolve(JSON.parse(fs.readFileSync(wc(ch, 'cosigned.json'), 'utf8')));
      } catch (e) { en.reject(e); }
    };
    if (cluster) {
      // The protocol takes the channel lock itself per CLI step (signPartial / merge run on every
      // host, including this one, from peer callbacks), so the round must NOT run under this
      // drain's lock: kick it off and return, releasing the lock at once.
      const en = fresh[0];
      cluster.cosign(ch, en.payload).then(en.resolve, en.reject);
      return;
    }
    if (fresh.length === 1) return soloOne(fresh[0]);
    // K > 1: project fat→slim (§M-4), spool one file per tx, hand a §M-1 manifest to cosign-batch.
    const spoolDir = wc(ch, 'batch_spool');
    fs.mkdirSync(spoolDir, { recursive: true });
    const files = [];
    try {
      fresh.forEach((en, i) => {
        const f = path.join('batch_spool', `tx_${Date.now()}_${i}.json`);
        fs.writeFileSync(wc(ch, f), JSON.stringify(projectToSlim(en.payload)));
        files.push(f);
      });
      fs.writeFileSync(wc(ch, 'batch_manifest.json'), JSON.stringify({ files }));
      console.log(`[batch] channel ${ch}: window of ${fresh.length} tx → cosign-batch`);
      cli(ch, ['cosign-batch', 'batch_manifest.json', 'batch_cosigned.json']);
      await flushPublishedHead(ch);
      const result = JSON.parse(fs.readFileSync(wc(ch, 'batch_cosigned.json'), 'utf8'));
      for (const en of fresh) en.resolve(result);
    } catch (e) {
      // A failed call may already have committed. Resolve acceptance first; only genuinely
      // unaccepted requests may fall back to solo signing (bounded by BATCH_WINDOW_MAX).
      console.error(`[batch] channel ${ch}: batch processing interrupted (${String(e.stderr || e.message || e).slice(0, 200)}); checking receipts before solo fallback`);
      // Sequentially: `soloOne` awaits the head flush, and each solo cosign advances the head, so a
      // later payload that still extends the OLD head is a stale anchor (409 → the wallet re-signs)
      // rather than a generic CLI failure. Parallel replay overwrote payload.json/cosigned.json and
      // released this lock with flushes still in flight.
      for (const en of fresh) {
        if (en.settled) continue;
        // Signing can commit before publication/backing fails. Never turn that ambiguity into
        // staleAnchor (which authorizes the wallet to create a different payment).
        try {
          const committed = sendReceipts.accepted(chDir(ch), sendReceipts.fatId(en.payload));
          if (committed) {
            await flushPublishedHead(ch);
            en.resolve(committed);
            continue;
          }
        } catch (recoveryError) { en.reject(recoveryError); continue; }
        const head = JSON.parse(fs.readFileSync(wc(ch, 'channel_snapshot.json'), 'utf8')).state.digest;
        const anchor = en.payload.anchorDigest || (en.payload.proposedNextState && en.payload.proposedNextState.prevDigest);
        if (String(anchor).toLowerCase() !== String(head).toLowerCase()) {
          const err = new Error('staleAnchor: payload does not extend the current head — re-sign against the latest snapshot');
          err.staleAnchor = true; en.reject(err); continue;
        }
        await soloOne(en);
      }
    } finally {
      for (const f of files) { try { fs.unlinkSync(wc(ch, f)); } catch (_) {} }
    }
  });
}

const cosignBatcher = createBatchWindow({
  windowMs: BATCH_WINDOW_MS,
  maxK: BATCH_WINDOW_MAX,
  drain: drainCosignWindow,
});

app.post('/api/cosign', (req, res) => {
  const ch = reqChannel(req);
  cosignBatcher.enqueue(ch, req.body).then(
    (result) => res.json(headAck(result)),
    (e) => {
      const error = fullCliError(e);
      console.error(error);
      // A KIT-PENDING head is a channel condition, not a relay failure: say which transition is
      // holding the channel (an inter-channel credit still pending on its source channel).
      const kitPending = /KIT-PENDING/.test(error) ? kitPendingHint(ch) : null;
      res.status(e.staleAnchor || kitPending ? 409 : 500).json(kitPending ? { error, ...kitPending } : { error });
    }
  );
});

// Inter-channel transfers still pending INTO `ch` that `ch` has already signed and whose live
// receive is not finished: these are the transitions that advanced `ch`'s signed head without an
// exit kit yet. (A credit whose source block is not posted is NOT one of them: the destination
// has not signed it and is not held.)
function kitPendingHint(ch) {
  let blocking = [];
  try {
    blocking = pendingInterCredits(ch).filter((c) => c.status === 'importing')
      .map((c) => ({ sourceChannel: c.sourceChannelId, txHash: c.txHash, createdAt: c.createdAt }));
  } catch (e) { /* unreadable directory: fall through to the generic hint */ }
  return {
    kitPending: true,
    hint: blocking.length
      ? `channel ${ch} is waiting for ${blocking.length} pending inter-channel credit(s) to be accepted by the live balance service; until then it cannot sign sends`
      : `channel ${ch}'s head has no exit-kit receipt; try POST /api/exit-kit/install?channel=${ch}`,
    blockingTransfers: blocking,
  };
}

// Balance-refresh: browser re-encrypts its own slot (RefreshPayload) → CLI members co-sign → returns
// the fully-signed next state for the browser to finalize. Lets a delegate send again after receiving.
app.post('/api/refresh-cosign', (req, res) => {
  const ch = reqChannel(req);
  withLock(ch, async () => {
    fs.writeFileSync(wc(ch, 'refresh_payload.json'), JSON.stringify(req.body));
    cli(ch, ['cosign-refresh', 'refresh_payload.json', 'refresh_cosigned.json']);
    await flushPublishedHead(ch); // the live balance refuses a later bind that skips this version
    res.json(headAck(JSON.parse(fs.readFileSync(wc(ch, 'refresh_cosigned.json'), 'utf8'))));
  }).catch((e) => {
    const error = fullCliError(e);
    console.error(error);
    res.status(500).json({ error });
  });
});

// Inter-channel send. `?channel=A` = the SOURCE channel. TWO phases since 2026-12-18:
// `cosign-inter-transfer` co-signs and commits A's debit (extending A's COMMITTED head) and only
// VALIDATES B's credit; B imports it later with `cosign-inter-credit`, which B's signer allows
// only once it reads on L1 that A's block is posted. There is still NO endpoint that trusts a
// request-body signed state (CRITICAL-1): phase 2 takes no request input at all, and the package
// it reads from disk is re-verified against L1 by B's signer (see channel_member/inter_credit.rs).
// Body = { debitPayload, transferDescriptor }. Returns { sourceHead, credit: { status: 'pending', … } }.
// Lock BOTH channels of an inter-channel transfer in sorted order so a concurrent B→A transfer
// can never deadlock against an A→B one.
function withInterLocks(a, b, fn) {
  if (!Number.isSafeInteger(b) || b === a) return withLock(a, fn);
  return a < b ? withLock(a, () => withLock(b, fn)) : withLock(b, () => withLock(a, fn));
}

// Sender-independent completion of an inter-channel transfer. Once `cosign-inter-transfer` has
// committed the debit, the transfer MUST land on the destination even if the browser that started
// it is gone: the relay retains the exact request and resumes it (a) before any new inter-channel
// send on that source channel, (b) at startup, and (c) on a periodic sweep. A resume that still
// fails (destination rejecting, daemon down) is logged and retried on the next occasion; the
// source channel keeps refusing a DIFFERENT transfer until it lands (409 from the shared module).
async function resumePendingInterTransferLocked(ch) {
  const pending = pendingInterTransfer(ch);
  if (!pending) return null;
  console.log(`[inter] channel ${ch}: resuming pending transfer ${pending.producerRequestId} → channel ${pending.destination} (signed=${pending.signed})`);
  return withInterLocks(ch, pending.destination, () => resumePendingInterTransfer(ch, interSendHooks));
}

// Phase 2 of an inter-channel transfer (owner decision 2026-12-18): the DESTINATION imports a
// credit only after its own signer reads on L1 that the source block is posted. The send has
// long returned by then, so this runs (a) right after the source block's publication, (b) at
// startup and (c) on the periodic sweep, under the destination's lock ONLY, and never waits for
// L1: a credit that is not importable yet is left for the next occasion.
async function importPendingInterCreditsLocked(ch, options) {
  if (pendingInterCredits(ch).length === 0) return [];
  return withLock(ch, () => completePendingInterCredits(ch, options));
}
// H5-02: every inter-channel debit is one more validity candidate to prove, post and finalize, in
// one queue for all channels, and every credit waits for that post. Off the devnet a NEW debit is
// refused (429, nothing signed) while more than this many producer blocks are not finalized on L1.
const INTER_MAX_UNPUBLISHED_BLOCKS = Math.max(1, parseInt(process.env.INTMAX_INTER_MAX_UNPUBLISHED_BLOCKS || '16', 10) || 16);
async function interSendBacklogRefusal(ch) {
  if (isDevnet()) return null;
  const backlog = Number((await producer.status()).blockNumber) - Number((await producer.validityStatus()).finalizedBlockNumber);
  if (backlog <= INTER_MAX_UNPUBLISHED_BLOCKS) return null; // an unreadable backlog (NaN) is refused too
  return { status: 429, body: { code: 'PUBLICATION_BACKLOG', error: `channel ${ch}: ${backlog} producer blocks are not finalized on L1 yet `
    + `(limit ${INTER_MAX_UNPUBLISHED_BLOCKS}); an inter-channel send is accepted again once they are published. Nothing was signed or sent.` } };
}
const interSendHooks = {
  admitNewTransfer: interSendBacklogRefusal,
  onSourceBlockPublished: (destination) => importPendingInterCreditsLocked(destination).then((results) => {
    for (const r of results) console.log(`[inter] channel ${destination}: credit ${r.txHash} → ${r.status}`);
  }),
};
const INTER_RESUME_MS = Math.max(5000, parseInt(process.env.INTMAX_INTER_RESUME_MS || '30000', 10) || 30000);
async function sweepPendingInterTransfers() {
  for (const ch of CHANNELS) {
    try {
      if (burnOperations.pending(ch)) await withLock(ch, () => burnOperations.run(ch, {}, {findActiveTicket,upsertTicket,getTicket:(ch,id)=>readTickets(ch).concat(readHistory(ch)).find(t=>t.id===id)}));
    } catch (error) { console.error('[burn recovery]', ch, String(error.message || error).slice(0,300)); }
    try {
      const r = await resumePendingInterTransferLocked(ch);
      if (r) console.log(`[inter] channel ${ch}: pending transfer resumed → ${r.status}`);
    } catch (e) {
      console.error(`[inter] channel ${ch}: pending transfer resume failed (will retry): ${String(e.stderr || e.message || e).slice(0, 300)}`);
    }
    try {
      for (const r of await importPendingInterCreditsLocked(ch, { sweep: true })) {
        if (r.status !== 'awaiting_post' && r.status !== 'awaiting_source') console.log(`[inter] channel ${ch}: credit ${r.txHash} → ${r.status}`);
      }
    } catch (e) {
      console.error(`[inter] channel ${ch}: pending credit import failed (will retry): ${String(e.stderr || e.message || e).slice(0, 300)}`);
    }
  }
}

// Ops: (re)archive the live balance service's exit kit for a channel's CURRENT head into the CLI
// state (`install-exit-kit`). Repairs a channel whose signer receipt is stale or unverifiable.
app.post('/api/exit-kit/install', (req, res) => {
  const ch = reqChannel(req);
  withLock(ch, () => installHeadExitKit(ch)).then(
    (out) => res.json({ ok: true, channel: ch, log: String(out || '').slice(-400) }),
    (e) => { const full = fullCliError(e); console.error(full); res.status(500).json({ error: full }); },
  );
});

app.get('/api/inter/pending', (req, res) => {
  const ch = reqChannel(req);
  const p = pendingInterTransfer(ch);
  // Credits on their way INTO this channel that it has not imported yet (it imports them after
  // their source block is posted on L1). Public summary only: no payload, no amount.
  let incomingCredits = [];
  try {
    incomingCredits = pendingInterCredits(ch)
      .map(({ txHash, sourceChannelId, recipientSlot, status, createdAt }) => ({ txHash, sourceChannelId, recipientSlot, status, createdAt }));
  } catch (e) { /* unreadable directory: report none */ }
  res.json(p
    ? { pending: true, channel: ch, destination: p.destination, signed: p.signed, producerRequestId: p.producerRequestId, createdAt: p.createdAt, incomingCredits }
    : { pending: false, channel: ch, incomingCredits });
});

app.post('/api/inter/send', (req, res) => {
  // H5-07: off the devnet the payee is credited only after this debit's block is posted on L1.
  // Never sign a debit whose block this host already knows it cannot post: validity publication
  // not configured or not funded (the burn's own test), or this channel's candidate withheld.
  if (!requireCapability(res, 'partialWithdrawal', 'An inter-channel send (its block must be posted on L1)')) return;
  const ch = reqChannel(req); // = source channel A
  const withheld = isDevnet() ? null : require('../../api/lib/wallet-l1').withheldCandidate(ch);
  if (withheld) {
    return res.status(501).json({ code: 'NOT_AVAILABLE', capability: 'interChannelSend',
      error: `An inter-channel send is not available on channel ${ch} now: its validity candidate ${withheld.candidateId} is withheld from L1 by the close freeze of channel(s) ${withheld.channels.join(', ')}. Nothing was signed or sent.` });
  }
  const descriptor = req.body && req.body.transferDescriptor;
  const destination = descriptor && Number(descriptor.destinationChannelId);
  if (!CHANNELS.includes(destination)) {
    return res.status(400).json({ error: `destination channel ${JSON.stringify(descriptor && descriptor.destinationChannelId)} is not served by this relay (channels ${CHANNELS.join(', ')})` });
  }
  // The daemon-backed shared module supplies the resident base-state nonce the legacy relay used
  // to lack (hence the old 503). Any transfer left pending on this source channel is completed
  // FIRST, so an abandoned sender never blocks the next one.
  const runLocked = async () => interChannelSend(ch, {
    debitPayload: fullDebitPayload(ch, req.body && req.body.debitPayload),
    transferDescriptor: descriptor,
    tokenIndex: req.body && req.body.tokenIndex,
  }, interSendHooks).then(({ status, body }) => res.status(status).json(delegateInterBody(body)));
  resumePendingInterTransferLocked(ch)
    .catch((e) => console.error(`[inter] channel ${ch}: pending transfer resume failed before a new send: ${String(e.stderr || e.message || e).slice(0, 300)}`))
    .then(() => withInterLocks(ch, destination, runLocked))
    .catch((e) => sendRouteError(res, e));
});

// ─── A-3 close lifecycle (close → settle → withdraw → claim) ────────────────────────────────────
// Thin wrappers over the CLI, same shape as /api/inter/send: the relay owns all members, so `close`
// aggregates the N-of-N co-signature in ONE command. The caller supplies the channel's deployed
// settlement-manager address (and, for close, the settlement-verifier `sv`); the rollup address is
// taken from the channel's own channel_backing.json. Heavy (real proving) — these block for minutes.
// SECURITY: wiring only. Soundness is in-circuit + on-chain (the CLI builds real proofs; the manager
// /rollup gate every payout). The manager/sv/recipient are passed straight to the CLI/forge.

// POST /api/close?channel=N  body: { manager, sv }
app.post('/api/close', (req, res) => {
  if (!requireCapability(res, 'channelClose', 'Closing a shared channel')) return;
  let ch;
  try { ch = reqChannel(req); } catch (e) { return sendRouteError(res, e); }
  withLock(ch, () => {
    const manager = req.body && req.body.manager;
    const sv = (req.body && req.body.sv) || '';
    if (!manager) throw new Error('close needs { manager }');
    const ticket = findActiveTicket(ch, 'full_withdrawal');
    if (ticket) { ticket.status = 'close_pending'; upsertTicket(ch, ticket); }
    const out = cli(ch, ['close', manager, RPC], { CLOSE_SV: sv });
    if (ticket) { ticket.status = 'close_done'; ticket.steps.close = { completedAt: Date.now() }; upsertTicket(ch, ticket); }
    res.json({ ok: true, log: out });
  // 409 { code: 'ChannelThawing', retryAt } inside the thaw that follows a cancel.
  }).catch((e) => sendCloseRouteError(res, e));
});

// POST /api/settle?channel=N  body: { manager }
app.post('/api/settle', (req, res) => {
  if (!requireCapability(res, 'channelClose', 'Closing a shared channel')) return;
  let ch;
  try { ch = reqChannel(req); } catch (e) { return sendRouteError(res, e); }
  withLock(ch, () => {
    const manager = req.body && req.body.manager;
    if (!manager) throw new Error('settle needs { manager }');
    const ticket = findActiveTicket(ch, 'full_withdrawal');
    if (ticket) { ticket.status = 'settle_pending'; upsertTicket(ch, ticket); }
    const out = cli(ch, ['settle', manager, RPC]);
    if (ticket) { ticket.status = 'settle_done'; ticket.steps.settle = { completedAt: Date.now() }; upsertTicket(ch, ticket); }
    res.json({ ok: true, log: out });
  }).catch((e) => sendRouteError(res, e));
});

// POST /api/withdraw?channel=N  body: { manager }  (rollup→manager via the full withdrawal pipeline)
app.post('/api/withdraw', (req, res) => {
  if (!requireCapability(res, 'channelClose', 'Closing a shared channel')) return;
  let ch;
  try { ch = reqChannel(req); } catch (e) { return sendRouteError(res, e); }
  withLock(ch, () => {
    const manager = req.body && req.body.manager;
    if (!manager) throw new Error('withdraw needs { manager }');
    const ticket = findActiveTicket(ch, 'full_withdrawal');
    if (ticket) { ticket.status = 'withdraw_pending'; upsertTicket(ch, ticket); }
    const out = cli(ch, ['withdraw', manager, RPC], { ROLLUP: rollupOf(ch) });
    if (ticket) { ticket.status = 'withdraw_done'; ticket.steps.withdraw = { completedAt: Date.now() }; upsertTicket(ch, ticket); }
    res.json({ ok: true, log: out });
  }).catch((e) => sendRouteError(res, e));
});

// Retired: this let the caller choose manager/slot/recipient and moved the Regev witness into the
// relay-owned CLI. Browser claims now use /api/browser-claim/*: the browser WASM owns the witness,
// while the relay derives every public authority from its durable settlement binding.
app.post('/api/claim', (req, res) => {
  void req;
  res.status(410).json({ error: 'legacy relay-owned claim is retired; use /api/browser-claim/*' });
});

// ─── L1 deposit + mid-channel import + partial withdrawal ─────────────────────────────────────

// The reorg depth `cosign-l1-deposit-import` will require for a deposit on `chainId`.
//
// SECURITY: DISPLAY ONLY, and deliberately a MIRROR rather than a control. The enforcing check is
// `min_confirmations_for` in src/bin/channel_member.rs (floor/default 0 on anvil 31337, default 3 on
// Sepolia, floor 1 and default 12 elsewhere), which reads the chain itself. This relay never passes a
// `min_confirmations` argument to the CLI, and the CLI clamps any explicit value UP to the floor —
// so nothing served here can lower the depth actually enforced. It exists only so the wallet can
// render "confirming (n/12)" instead of an error while a fresh deposit matures.
// Keep in sync with wallet-relay-ec2.js.
function minConfirmationsForDisplay(chainId) {
  return chainId === 31337 ? 0 : chainId === 11155111 ? 3 : 12;
}

app.get('/api/health', (req, res) => res.json({ ok: true, chainId: relayChainId(), channels: CHANNELS,
  capabilities: capabilities(), unavailable: unavailableReasons() }));

// GET /api/deployment?channel=N
// The channel's L1 deployment (chain and rollup): what saved records are scoped to, the network a
// wallet must be on, and the rollup a claim pays from. Never a deposit target.
function deploymentOf(ch) {
  const backing = JSON.parse(fs.readFileSync(wc(ch, 'channel_backing.json'), 'utf8'));
  if (!backing.rollup) throw new Error('no rollup in channel_backing.json');
  // H5-11: `rpc` is what a wallet is offered when it does not know the chain. Never the relay's
  // own RPC off the devnet (a keyed provider URL would be published, and its quota is what the
  // relay's own L1 reads run on): PUBLIC_RPC when the operator names one, else the field is absent.
  return { backing, info: { rollup: backing.rollup, rpc: process.env.PUBLIC_RPC || (isDevnet() ? RPC : undefined), chainId: relayChainId(),
    minConfirmations: minConfirmationsForDisplay(relayChainId()) } };
}
app.get('/api/deployment', (req, res) => {
  try { res.json(deploymentOf(reqChannel(req)).info); }
  catch (e) { res.status(500).json({ error: String(e.message || e) }); }
});

// GET /api/deposit-info?channel=N
// Returns the on-chain addresses and ABI info needed for the browser to send a deposit tx via
// MetaMask (native ETH or any L1-registered ERC-20 — `rollup` is both the deposit target and the
// ERC-20 approve spender). Only where deposits can be withdrawn again (capability `deposit`).
app.get('/api/deposit-info', async (req, res) => {
  if (!requireCapability(res, 'deposit', 'Depositing')) return;
  try {
    const ch = reqChannel(req);
    const { backing, info } = deploymentOf(ch);
    if (!backing.deposit_recipient) throw new Error('no deposit_recipient in channel_backing.json');
    // The recipient's salt must exist on a peer before anyone deposits to it (see live-replica.js).
    if (!(await liveReplica.ensureReplicated(ch, 'deposit-info'))) {
      return res.status(503).json({ error: `channel ${ch}: no cluster peer holds the private base state yet; deposits are withheld until one acknowledges` });
    }
    res.json({ ...info, depositRecipient: backing.deposit_recipient });
  } catch (e) { res.status(500).json({ error: String(e.message || e) }); }
});

// `IntmaxRollup.depositFee()` in wei: the non-refundable native fee each deposit carries on top
// of its amount. A rollup deployed before the fee existed has no such getter and charges nothing.
function depositFeeWei(rollup) {
  try {
    return BigInt(sh('cast', ['call', rollup, 'depositFee()(uint256)', '--rpc-url', RPC], { stdio: 'pipe' })
      .trim().split(/\s+/)[0]);
  } catch (_) { return 0n; }
}

// POST /api/l1-deposit?channel=N  body: { amount } (base units)
// Fallback: sends a deposit via the relay's anvil dev key (for non-MetaMask testing).
app.post('/api/l1-deposit', (req, res) => {
  // Funded by the relay with the PUBLIC Anvil dev key: a devnet test convenience only.
  if (!requireDevnet(res, 'The relay-funded deposit')) return;
  let ch;
  try { ch = reqChannel(req); } catch (e) { return sendRouteError(res, e); }
  withLock(ch, () => {
    const amount = req.body && req.body.amount;
    if (!amount) throw new Error('l1-deposit needs { amount }');
    const backing = JSON.parse(fs.readFileSync(wc(ch, 'channel_backing.json'), 'utf8'));
    if (!backing.rollup) throw new Error('no rollup in channel_backing.json');
    if (!backing.deposit_recipient) throw new Error('no deposit_recipient in channel_backing.json');
    const out = sh('cast', [
      'send', backing.rollup,
      'deposit(bytes32,uint32,uint256,bytes32)',
      backing.deposit_recipient, '0', String(amount),
      '0x0000000000000000000000000000000000000000000000000000000000000000',
      // Exactly the amount plus the rollup's non-refundable deposit fee (`depositFee()`).
      '--value', String(BigInt(amount) + depositFeeWei(backing.rollup)),
      '--private-key', ANVIL0, '--rpc-url', RPC, '--json',
    ], { stdio: 'pipe' });
    const txHash = (out.match(/"transactionHash"\s*:\s*"(0x[0-9a-fA-F]+)"/) || [])[1] || '';
    const depositor = sh('cast', ['wallet', 'address', '--private-key', ANVIL0], { stdio: 'pipe' }).trim();
    fs.writeFileSync(wc(ch, 'pending_deposit.json'), JSON.stringify({
      depositor, amount: String(amount), txHash,
    }));
    res.json({ ok: true, txHash, depositor });
  }).catch((e) => sendRouteError(res, e));
});

// POST /api/import-deposit?channel=N  body: { recipientSlot, depositor?, amount? }
// Fold a pending L1 deposit into the channel's balance (mid-channel deposit).
// If depositor+amount are provided (MetaMask flow), uses those directly.
// Otherwise reads from pending_deposit.json (fallback relay-deposit flow).
// SECURITY: mirrors the EC2 relay — `depositor`/`amount` are no longer accepted; the CLI reads
// them from the on-chain `Deposited` log. See doc/tasks/deposit-import-threat-model.md.
app.post('/api/import-deposit', (req, res) => {
  const ch = reqChannel(req);
  if (!isDevnet()) return importViaSequencer(ch, req, res);
  withLock(ch, async () => {
    const b = req.body || {};
    if (b.depositor !== undefined || b.amount !== undefined || b.tokenIndex !== undefined) {
      throw new Error('import-deposit no longer accepts { depositor, amount, tokenIndex }: they are read from the on-chain Deposited log. Send { recipientSlot, txHash }.');
    }
    const slot = b.recipientSlot !== undefined ? b.recipientSlot : 0;
    let txHash = b.txHash;
    // The browser (MetaMask) path always sends its own txHash: that deposit is signed by the user's
    // wallet, whose address IS the slot's bound B-1b recipient, so the CLI's depositor<->slot
    // binding must hold and NO flag is passed. The fallback file is written only by the
    // server-key `/api/l1-deposit` route, where the depositor is the operator and bound to no slot.
    let operatorFunded = false;
    if (txHash === undefined) {
      const dep = JSON.parse(fs.readFileSync(wc(ch, 'pending_deposit.json'), 'utf8'));
      if (!dep.txHash) throw new Error('pending_deposit.json has no txHash — cannot verify the deposit on-chain');
      txHash = dep.txHash;
      operatorFunded = true;
    }
    if (!/^0x[0-9a-fA-F]{64}$/.test(String(txHash))) throw new Error('txHash must be 0x + 64 hex chars');
    if (!/^[0-9]{1,4}$/.test(String(slot))) throw new Error('recipientSlot must be a small decimal integer');
    await importL1Deposit(ch, slot, txHash, { allowUnboundDepositor: operatorFunded });
    const depTicket = findActiveTicket(ch, 'deposit');
    if (depTicket && String(depTicket.params?.txHash).toLowerCase() === txHash.toLowerCase()) { depTicket.status = 'import_done'; depTicket.steps.import = { completedAt: Date.now() }; upsertTicket(ch, depTicket); }
    delegateReply(ch, req, res);
    // A failing `channel_member` step writes its real diagnosis to STDOUT and only its persistent
    // key-safety banner to STDERR, so `e.stderr` alone hides the actual cause (a CLI exit surfaced
    // as just the banner). Surface message + stdout + stderr so the wallet shows why an import
    // failed instead of an opaque warning.
  }).catch((e) => { const full = fullCliError(e); console.error(full); res.status(500).json({ error: full }); });
});

// On a public chain every deposit is consumed by the deposit sequencer, in the rollup's deposit
// order, whoever is online (api/lib/deposit-sequencer.js). The browser's import runs the
// sequencer through its own deposit and reports the outcome; the credited slot is the one bound
// to the depositing wallet, as the CLI's B-1b rule requires. No channel lock is held here: the
// sequencer takes each channel's lock itself, in deposit order.
function importViaSequencer(ch, req, res) {
  (async () => {
    const b = req.body || {};
    if (b.depositor !== undefined || b.amount !== undefined || b.tokenIndex !== undefined) {
      throw new Error('import-deposit no longer accepts { depositor, amount, tokenIndex }: they are read from the on-chain Deposited log. Send { recipientSlot, txHash }.');
    }
    if (!/^0x[0-9a-fA-F]{64}$/.test(String(b.txHash))) throw new Error('txHash must be 0x + 64 hex chars');
    const outcome = await depositSequencer.importThrough(ch, b.txHash, withLock);
    await withLock(ch, async () => {
      const depTicket = findActiveTicket(ch, 'deposit');
      if (depTicket && String(depTicket.params?.txHash).toLowerCase() === String(b.txHash).toLowerCase()) {
        depTicket.status = 'import_done'; depTicket.steps.import = { completedAt: Date.now() }; upsertTicket(ch, depTicket);
      }
    });
    if (b.recipientSlot !== undefined && outcome.slot !== undefined && Number(b.recipientSlot) !== outcome.slot) {
      console.error(`import-deposit: ${b.txHash} credited slot ${outcome.slot} (its depositor's), not the requested ${b.recipientSlot}`);
    }
    delegateReply(ch, req, res);
  })().catch((e) => {
    const full = fullCliError(e); console.error(full);
    // Not failures but waits: the chain's confirmation depth and the deposit queue.
    res.status(/confirmation\(s\), need|queued behind/.test(full) ? 409 : 500).json({ error: full });
  });
}

// ─── Testnet $ITX faucet ───────────────────────────────────────────────────────────────────
// GET  /api/faucet            → { enabled } (+ tokenIndex/amount/cooldownMs when enabled).
//                               Always 200 so the wallet can ask without generating errors.
// POST /api/faucet { slot }   → the fresh snapshot (+ `_faucet`), or 404 when disabled.
app.get('/api/faucet', (req, res) => {
  res.json(faucetPolicy ? faucetPolicy.publicInfo(FAUCET) : { enabled: false });
});

app.post('/api/faucet', (req, res) => {
  // Disabled ⇒ the endpoint does not exist. No hints, no partial behaviour.
  if (!FAUCET.enabled) return res.status(404).json({ error: 'faucet not available' });
  const ch = reqChannel(req);
  withLock(ch, async () => {
    const slot = req.body && req.body.slot;
    const amount = FAUCET.dripAmount.toString();
    const localTokenSlot = faucetLocalTokenSlot(ch);
    // A corrupt ledger THROWS here and the request 500s — never "start from empty", which would
    // re-open the faucet to every slot that already drank.
    const state = readFaucetState(ch);
    const verdict = faucetPolicy.checkEligibility({
      config: FAUCET,
      slot,
      activeSlots: activeSlotCount(ch),
      localTokenSlot,
      state,
      now: Date.now(),
    });
    if (!verdict.ok) {
      if (verdict.alreadyFunded) {
        return delegateReply(ch, req, res, { _faucet: { funded: true, alreadyFunded: true, amount, tokenIndex: FAUCET.tokenIndex, tokenSlot: localTokenSlot } });
      }
      const status = verdict.code === 'cooldown' || verdict.code === 'cap_reached' ? 429 : 400;
      return res.status(status).json({ error: verdict.reason, code: verdict.code, retryAfterMs: verdict.retryAfterMs });
    }

    // RESERVE FIRST (see the security contract above), then move the value.
    writeFaucetState(ch, faucetPolicy.reserveDrip(state, slot, amount, Date.now()));
    console.log(`[faucet] channel ${ch}: drip reserved — ${amount} of base token ${FAUCET.tokenIndex} (local slot ${localTokenSlot}) from slot ${FAUCET.faucetSlot} → slot ${slot}`);
    try {
      // No refresh leg: `send` opens the faucet's position by DECRYPTION (refresh-free
      // decrypted-send proof), so the L1-deposit-imported supply and every previous drip's
      // `after` are spendable directly; every co-signer re-verifies the proof before signing.
      cli(ch, ['send', String(FAUCET.faucetSlot), String(slot), amount, 'faucet_payload.json', String(localTokenSlot)]);
      cli(ch, ['cosign', 'faucet_payload.json', 'faucet_cosigned.json']);
      await flushPublishedHead(ch); // same one-version-at-a-time rule as every other cosign
    } catch (e) {
      writeFaucetState(ch, faucetPolicy.settleDrip(readFaucetState(ch), slot, 'failed'));
      console.error(`[faucet] channel ${ch}: drip to slot ${slot} FAILED (reservation kept): ${String(e.stderr || e.message || e).slice(0, 200)}`);
      throw e;
    }
    writeFaucetState(ch, faucetPolicy.settleDrip(readFaucetState(ch), slot, 'done'));
    console.log(`[faucet] channel ${ch}: DRIPPED ${amount} of base token ${FAUCET.tokenIndex} to slot ${slot}`);
    delegateReply(ch, req, res, { _faucet: { funded: true, alreadyFunded: false, amount, tokenIndex: FAUCET.tokenIndex, tokenSlot: localTokenSlot } });
  }).catch((e) => { console.error(e.stderr ? String(e.stderr) : (e.message||e)); res.status(500).json({ error: String(e.stderr || e.message || e) }); });
});

// POST /api/cosign-burn?channel=N  body: { debitPayload, transferDescriptor, amount?, recipient? }
// Co-sign a burn send (partial withdrawal debit leg).
app.post('/api/cosign-burn', (req, res) => {
  if (!requireCapability(res, 'partialWithdrawal', 'Withdrawal (burn and settle on L1)')) return;
  const ch = reqChannel(req);
  // A replay of the burn that already owns the channel is answered from its record (a different
  // burn is refused by burnOperations while that ticket is active).
  const active = findActiveTicket(ch, 'partial_withdrawal');
  withLock(ch, async () => {
    // A new burn re-checks, just before it is signed, that the operator can still fund it.
    if ((!active || active.status === 'claim_pending') && !isDevnet() && !(await checkSettlementFunding()).ok) {
      throw Object.assign(new Error(`Withdrawal is not available now: ${settlementFunding.reason}. Nothing was signed or sent.`),
        { status: 501, code: 'NOT_AVAILABLE' });
    }
    const body = req.body && req.body.debitPayload
      ? { ...req.body, debitPayload: fullDebitPayload(ch, req.body.debitPayload) } : req.body;
    const cosignedHead = await burnOperations.run(ch, body, {findActiveTicket,upsertTicket,getTicket:(ch,id)=>readTickets(ch).concat(readHistory(ch)).find(t=>t.id===id)});
    res.json(headAck(cosignedHead));
    // Public chain: settle it on L1 in the background, starting now; the channel stays open.
    pwSettlement.start(ch);
  }).catch((e) => sendRouteError(res, e));
});

// POST /api/deploy-settlement?channel=N   (idempotent)
// Deploy ChannelSettlementManager + ChannelSettlementVerifier on anvil for this channel.
app.post('/api/deploy-settlement', (req, res) => {
  if (!requireCapability(res, 'channelClose', 'Deploying a settlement stack from a browser')) return;
  const ch = reqChannel(req);
  withLock(ch, () => {
    if (fs.existsSync(wc(ch, 'settlement.json'))) {
      return res.json(JSON.parse(fs.readFileSync(wc(ch, 'settlement.json'), 'utf8')));
    }
    cli(ch, ['deploy-settlement', RPC]);
    const s = JSON.parse(fs.readFileSync(wc(ch, 'settlement.json'), 'utf8'));
    let ticket = findActiveTicket(ch, 'full_withdrawal');
    if (!ticket) {
      ticket = { id: 'fw_' + crypto.randomUUID(), type: 'full_withdrawal', status: 'deploy_done', createdAt: Date.now(), updatedAt: Date.now(),
        params: { manager: s.manager, verifier: s.verifier },
        steps: { deploy: { completedAt: Date.now(), manager: s.manager, verifier: s.verifier }, close: null, settle: null, withdraw: null, claim: null } };
    } else {
      ticket.status = 'deploy_done'; ticket.params.manager = s.manager; ticket.params.verifier = s.verifier;
      ticket.steps.deploy = { completedAt: Date.now(), manager: s.manager, verifier: s.verifier };
    }
    upsertTicket(ch, ticket);
    res.json(s);
  }).catch((e) => { console.error(e.stderr ? String(e.stderr) : (e.message||e)); res.status(500).json({ error: String(e.stderr || e.message || e) }); });
});

// ─── Late deposit: post-close refund of an L1 deposit no signed state imported ───────────────
// SECURITY (Immunefi #104912, #104915): CloseFundingMaterializer has NO late cursor. A late claim
// proves ONE receive step from `prev` = this host's own Balance commitment of the CLOSED HEAD, and
// L1 admits `prev` iff `isLateClaimStart(channel, prev)`: a verified CloseAssetBacking proof
// attested that commitment for the finalized (settled chain, fund vector) composition. The proof's
// `next` is ignored on L1 and is never the start of another claim. So every stranded deposit of a
// close is prepared from the SAME start, in any order or concurrently, and nothing is "adopted"
// between claims; `lateReceiveNullifierUsed` alone makes each refund unique.
//
// POST /api/late-deposit/prepare?channel=N  body: { request?, depositSalt? }
//   `request` = the rollup `Deposited` event's fields as the producer journals them
//   ({ depositIndex, depositor, recipient, tokenIndex, amount, auxData, expectedDepositHashChain });
//   `depositSalt` = the channel's deposit salt (channel_backing.json `deposit_salt` for the
//   setup-backing recipient). Both may be omitted when this host's daemon received the deposit
//   before the close (it retained that pre-receive generation with them). The closed head (close
//   id, finalized H1, finalized settled-tx chain) is read from the settlement contracts at the
//   FINALIZED block, and the start is the daemon's generation of that head which L1 admits.
//   Writes ch<N>/late_deposit_<nullifier>.json (0600) and returns the statement; then:
// POST /api/late-deposit/claim?channel=N  body: { nullifier }
//   sends CloseFundingMaterializer.claimLateDeposit(manager, compactProof) with the relay's L1 key.
// POST /api/late-claim/attest-start?channel=N  body: { closedHead? }
//   only when prepare answers LATE_CLAIM_START_NOT_ATTESTED (the close was materialized with
//   someone else's backing of the same composition): sends
//   CloseFundingMaterializer.attestSignedHeadBacking(manager, <this host's own backing proof>).
//   Permissionless and idempotent. Retry prepare once that transaction is finalized.
//   Any holder of the private base state can run all three (every cluster host, see live-replica.js).
function lateDepositSettlement(ch) {
  const s = JSON.parse(fs.readFileSync(wc(ch, 'settlement.json'), 'utf8'));
  const materializer = s.close_funding_materializer || s.closeFundingMaterializer;
  if (!s.manager || !materializer) throw new Error('settlement.json lacks manager / close_funding_materializer');
  return { manager: s.manager, materializer };
}
// The ABI encoding of `(address, bytes)` arguments, without the selector, as hex without 0x.
function abiEncodeAddressBytes(address, bytes) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(address)) throw new Error(`not an address: ${address}`);
  const word = (hex) => hex.padStart(64, '0');
  const data = bytes.toString('hex');
  return word(address.slice(2).toLowerCase()) + word((64).toString(16)) + word(bytes.length.toString(16))
    + data + '0'.repeat((64 - (data.length % 64)) % 64);
}
// The closed head and the late-claim start set, read at the FINALIZED block: a start must never
// be rolled back by a reorg. Throws while the channel has no finalized materialized close.
const ZERO_WORD_RE = /^0x0+$/;
function lateClaimContext(ch) {
  const { manager, materializer } = lateDepositSettlement(ch);
  const call = (to, sig, ...args) => require('../../api/lib/cli').sh('cast', ['call', to, sig, ...args,
    '--block', 'finalized', '--rpc-url', RPC], { stdio: 'pipe' }).trim().split(/\s+/)[0];
  const closeIntentDigest = call(materializer, 'materializedChannelExit(uint32)(bytes32)', String(ch));
  const statementKey = call(materializer, 'materializedBackingStatementKey(uint32)(bytes32)', String(ch));
  if (ZERO_WORD_RE.test(closeIntentDigest) || ZERO_WORD_RE.test(statementKey)) {
    throw new Error(`channel ${ch} has no finalized materialized close on ${materializer}: nothing to refund against yet`);
  }
  return {
    manager, materializer, closeIntentDigest, statementKey,
    finalBalanceStateH1: call(manager, 'finalizedBalanceStateH1()(bytes32)'),
    finalizedSettledTxChain: call(manager, 'finalizedSettledTxChain()(bytes32)'),
    finalizedTokenFundsDigest: call(manager, 'finalizedTokenFundsDigest()(bytes32)'),
    isLateClaimStart: (commitment) =>
      call(materializer, 'isLateClaimStart(uint32,bytes32)(bool)', String(ch), commitment) === 'true',
    nullifierUsed: (nullifier) =>
      call(materializer, 'lateReceiveNullifierUsed(uint32,bytes32)(bool)', String(ch), nullifier) === 'true',
    // The member set `claimLateIncoming` compares a signed-head claim with: the materializer's
    // own rollup, the channel's registration-time IMCM commitment.
    registeredMemberSetCommitment: () =>
      call(call(materializer, 'rollup()(address)'), 'channelMemberSetCommitment(uint32)(bytes32)', String(ch)),
  };
}
// This host's Balance generations of the closed head, and the one L1 admits as a late-claim start
// (null when none is attested yet). Pure read; independent of every earlier late claim.
async function lateClaimStart(ch, context) {
  const { starts } = await producer.liveLateClaimStarts(ch, context.finalizedSettledTxChain);
  if (!Array.isArray(starts) || starts.length === 0) {
    throw new Error(`this host holds no Balance generation of channel ${ch}'s closed head ` +
      `(finalized settled-tx chain ${context.finalizedSettledTxChain}): it cannot build a late claim for this close`);
  }
  return { starts, start: starts.find((candidate) => context.isLateClaimStart(candidate.commitment)) || null };
}
function lateClaimStartNotAttested(ch, context, starts) {
  const error = new Error(
    `none of this host's closed-head Balance commitments (${starts.map((c) => c.commitment).join(', ')}) is a late-claim ` +
    `start on ${context.materializer} yet (isLateClaimStart is false at the finalized block; backing statement key ` +
    `${context.statementKey}). Attest this host's own backing first: POST /api/late-claim/attest-start?channel=${ch}, ` +
    'then retry once that transaction is finalized.');
  error.status = 409;
  error.code = 'LATE_CLAIM_START_NOT_ATTESTED';
  return error;
}
function writePrivateJsonAtomic(file, value) {
  const temporary = `${file}.${process.pid}.${crypto.randomUUID()}.tmp`;
  fs.writeFileSync(temporary, JSON.stringify(value), { mode: 0o600 });
  fs.renameSync(temporary, file);
}
// No channel lock: the handler reads finalized L1 state and the daemon's read-only late-claim
// start, and writes one file named by the deposit's own nullifier. Prepares of different deposits
// of one close do not depend on each other, on their order, or on any claim being sent.
app.post('/api/late-deposit/prepare', (req, res) => {
  let ch;
  try { ch = reqChannel(req); } catch (e) { return sendRouteError(res, e); }
  (async () => {
    const context = lateClaimContext(ch);
    const { starts, start } = await lateClaimStart(ch, context);
    if (!start) throw lateClaimStartNotAttested(ch, context, starts);
    const { manager, materializer, closeIntentDigest, finalBalanceStateH1, finalizedSettledTxChain } = context;
    const body = req.body || {};
    const out = await producer.livePrepareLateDeposit(ch, {
      closeIntentDigest, finalBalanceStateH1, finalizedSettledTxChain, startCommitment: start.commitment,
      ...(body.request ? { request: body.request } : {}),
      ...(body.depositSalt ? { depositSalt: body.depositSalt } : {}),
    });
    const statement = out.prepared.statement;
    const file = wc(ch, `late_deposit_${statement.depositNullifier}.json`);
    writePrivateJsonAtomic(file, { channel: ch, manager, materializer, closeIntentDigest, finalBalanceStateH1,
      finalizedSettledTxChain, startCommitment: start.commitment, preparedAt: Date.now(), ...out });
    return { statement, startCommitment: start.commitment, startSource: out.startSource,
      fromRetainedPreReceiveGeneration: out.fromRetainedPreReceiveGeneration, file: path.basename(file),
      alreadyClaimed: context.nullifierUsed(statement.depositNullifier),
      next: `POST /api/late-deposit/claim?channel=${ch} { "nullifier": "${statement.depositNullifier}" }` };
  })().then((out) => res.json(out)).catch((e) => sendRouteError(res, e));
});
// The L1 sends share the relay's L1 key, so they stay under the channel lock (nonce order only:
// no late claim waits for another one to be mined or finalized).
function sendMaterializerProofCall(materializer, manager, signature, proofBytes) {
  const helper = require('../../api/lib/cli');
  // The proof is ~130 KB (~260,000 hex characters), over Linux's 131,071-byte argument limit:
  // `cast send <materializer> <sig> <manager> <proof>` cannot start on the host (E2BIG).
  // channel_member signs the call with the same L1 signer and reads the calldata from stdin.
  const calldata = helper.sh('cast', ['sig', signature], { stdio: 'pipe' }).trim()
    + abiEncodeAddressBytes(manager, Buffer.from(proofBytes));
  const out = helper.sh(helper.CLI, ['l1-call', RPC, materializer], { input: calldata, stdio: 'pipe' });
  return {
    txHash: (out.match(/"transactionHash"\s*:\s*"(0x[0-9a-fA-F]+)"/) || [])[1] || '',
    status: (out.match(/"status"\s*:\s*"(0x[0-9a-fA-F]+)"/) || [])[1] || '',
  };
}
// J1-06: these routes are unauthenticated and pay L1 gas with the relay's key. Their "already
// done" reads are made at the FINALIZED block, so until a sent transaction is finalized (minutes)
// every repeat of the request sent it again. A send is not repeated before LATE_RESEND_MS
// (15 min; INTMAX_LATE_RESEND_MS) have passed, whether it succeeded or reverted (a reverted send
// cost gas too, and a caller can make one revert): 409, nothing sent. The number of prepared
// claims is the caller's choice (one per dust deposit), so all relay-paid late sends together
// are also capped per hour (INTMAX_LATE_SENDS_PER_HOUR, default 20): 429, nothing sent.
const LATE_RESEND_MS = Math.max(0, parseInt(process.env.INTMAX_LATE_RESEND_MS || '', 10) || 15 * 60 * 1000);
const LATE_SENDS_PER_HOUR = Math.max(1, parseInt(process.env.INTMAX_LATE_SENDS_PER_HOUR || '', 10) || 20);
const lateSendTimes = [];
function refuseRecentLateSend(sent, what) {
  const age = sent ? Date.now() - Number(sent.sentAt) : NaN;
  if (age >= 0 && age < LATE_RESEND_MS) {
    throw Object.assign(new Error(`${what} was sent ${Math.round(age / 1000)} s ago (transaction ${sent.txHash || 'unknown'}); `
      + `it is not sent again before it had ${Math.round(LATE_RESEND_MS / 1000)} s to finalize. Nothing was sent.`),
      { status: 409, code: 'LATE_CALL_RECENTLY_SENT' });
  }
  while (lateSendTimes.length && Date.now() - lateSendTimes[0] >= 3600_000) lateSendTimes.shift();
  if (lateSendTimes.length >= LATE_SENDS_PER_HOUR) {
    throw Object.assign(new Error(`this host already paid for ${LATE_SENDS_PER_HOUR} late-claim transactions in the last hour; `
      + `retry later, or send the claim yourself (the L1 call is permissionless). Nothing was sent.`),
      { status: 429, code: 'LATE_CALL_BUDGET' });
  }
  lateSendTimes.push(Date.now());
}
app.post('/api/late-deposit/claim', (req, res) => {
  let ch;
  try { ch = reqChannel(req); } catch (e) { return sendRouteError(res, e); }
  withLock(ch, () => {
    const nullifier = String((req.body && req.body.nullifier) || '');
    if (!/^0x[0-9a-fA-F]{64}$/.test(nullifier)) throw new Error('late-deposit claim needs { nullifier } (0x + 64 hex)');
    const file = wc(ch, `late_deposit_${nullifier}.json`);
    if (!fs.existsSync(file)) throw new Error(`no prepared late deposit ${nullifier} for channel ${ch}: run /api/late-deposit/prepare first`);
    const prepared = JSON.parse(fs.readFileSync(file, 'utf8'));
    const context = lateClaimContext(ch);
    const { manager, materializer } = context;
    if (prepared.manager !== manager || prepared.materializer !== materializer) throw new Error('prepared late deposit names another settlement');
    const statement = prepared.prepared.statement;
    // Precise refusals instead of the materializer's one opaque `InvalidLateDeposit()`.
    if (context.nullifierUsed(statement.depositNullifier)) {
      return { alreadyClaimed: true, statement, depositor: statement.depositor,
        howTo: 'this deposit was already refunded on L1 (lateReceiveNullifierUsed); the depositor withdraws the credit from the rollup' };
    }
    if (!context.isLateClaimStart(statement.previousBalanceCommitment)) {
      const error = new Error(
        `prepared late deposit ${nullifier} starts from ${statement.previousBalanceCommitment}, which is not a late-claim start on ` +
        `${materializer} (an artifact prepared from the pre-fix late cursor, or from a continuation of another claim, can never be ` +
        `admitted): run /api/late-deposit/prepare again`);
      error.status = 409; error.code = 'LATE_CLAIM_START_NOT_ATTESTED';
      throw error;
    }
    refuseRecentLateSend(prepared.claim, `late deposit claim ${nullifier}`);
    const { txHash, status } = sendMaterializerProofCall(materializer, manager, 'claimLateDeposit(address,bytes)', prepared.prepared.compactProof);
    writePrivateJsonAtomic(file, { ...prepared, claim: { txHash, status, sentAt: Date.now() } });
    return { txHash, status, statement, depositor: statement.depositor,
      howTo: 'the depositor withdraws the credited amount from the rollup (pendingWithdrawals / pendingTokenWithdrawals) with its own wallet' };
  }).then((out) => res.json(out)).catch((e) => sendRouteError(res, e));
});
app.post('/api/late-claim/attest-start', (req, res) => {
  let ch;
  try { ch = reqChannel(req); } catch (e) { return sendRouteError(res, e); }
  withLock(ch, async () => {
    const context = lateClaimContext(ch);
    const { start } = await lateClaimStart(ch, context);
    if (start) return { alreadyAttested: true, startCommitment: start.commitment };
    const attestFile = wc(ch, 'late_claim_attest_start.json');
    let attested = null;
    try { attested = JSON.parse(fs.readFileSync(attestFile, 'utf8')); } catch (e) { /* never sent */ }
    refuseRecentLateSend(attested, `the late-claim start attestation of channel ${ch}`);
    const body = req.body || {};
    const backing = await producer.liveLateClaimStartBacking(ch, {
      finalizedSettledTxChain: context.finalizedSettledTxChain,
      finalizedTokenFundsDigest: context.finalizedTokenFundsDigest,
      ...(body.closedHead ? { closedHead: body.closedHead } : {}),
    });
    const { txHash, status } = sendMaterializerProofCall(context.materializer, context.manager,
      'attestSignedHeadBacking(address,bytes)', backing.compactProof);
    writePrivateJsonAtomic(attestFile, { txHash, status, sentAt: Date.now() });
    return { txHash, status, startCommitment: backing.commitment, startSource: backing.source,
      next: `once ${txHash || 'the transaction'} is finalized: POST /api/late-deposit/prepare?channel=${ch}` };
  }).then((out) => res.json(out)).catch((e) => sendRouteError(res, e));
});

// ─── Late incoming: post-close claim of an inter-channel payment no signed state imported ────
// The payment finalized on L1 but this channel closed before importing it. Like a late deposit
// it is ONE receive step from this host's closed-head Balance generation that L1 admits
// (`isLateClaimStart`), independent of every other late claim, and it shares their nullifier set.
// It additionally carries the payee's RECIPIENT BINDING: a proof, made with the payee's Regev
// secret key, that opens the payee's slot leaf (key digest, L1 exit address) under a head.
//
// SECURITY (Immunefi #105082): WHICH HEAD. The binding opens the closed head when it has the
// payee's slot. A payee that joined on an N-of-N signed head which never became the close head
// (the head sat on an unposted own send when the channel froze) has no slot there; its binding
// opens that signed head and carries the head's proof, and L1 accepts it iff the head's signers
// are the channel's registered member set. `channel_member late-incoming-binding` applies that
// rule over the signed-head archive, the daemon reads the mode back from the binding proof, and
// this route compares the signers with `rollup.channelMemberSetCommitment` (finalized block)
// before the heavy proof and again on the proved statement (api/lib/late-incoming-head.js).
//
// POST /api/late-incoming/prepare?channel=N
//   body: { transferDescriptor, sourceArtifact? | producerRequestId?, signedHead?, binding? }
//   `transferDescriptor` / `sourceArtifact`: the sender's, exactly as an ordinary inter-channel
//   receive takes them; `producerRequestId` fetches the artifact from this daemon when the source
//   channel is served here. `binding`: a recipient-binding artifact made by the payee's own
//   wallet, for a payee whose key this host does not hold; without it the host proves the binding
//   for a slot whose key it can derive. `signedHead`: the digest of the archived head to open
//   instead of the newest one that has the payee's slot.
//   Writes ch<N>/late_incoming_<receive nullifier>.json (0600) and returns the statement; then:
// POST /api/late-incoming/claim?channel=N  body: { nullifier }
//   sends CloseFundingMaterializer.claimLateIncoming(manager, compactProof) with the relay's L1
//   key. The payout is credited on the Manager to the slot's signed exit address.
function lateIncomingBadRequest(message) { return Object.assign(new Error(message), { status: 400 }); }
// The recipient binding for a payee whose Regev key this host derives. Runs the CLI in the
// channel directory (its signed-head archive and Falcon aggregate cache live there).
function proveLateRecipientBinding(ch, context, descriptor, signedHead) {
  if (signedHead !== undefined && !/^0x[0-9a-fA-F]{64}$/.test(String(signedHead))) {
    throw lateIncomingBadRequest('signedHead must be the 0x + 64 hex digest of an archived signed head');
  }
  const tag = `${process.pid}.${crypto.randomUUID()}`;
  const descriptorFile = `late_incoming_descriptor.${tag}.json`;
  const bindingFile = `late_incoming_binding.${tag}.json`;
  try {
    fs.writeFileSync(wc(ch, descriptorFile), JSON.stringify(descriptor), { mode: 0o600 });
    cli(ch, ['late-incoming-binding', descriptorFile, context.closeIntentDigest, context.finalBalanceStateH1, bindingFile,
      ...(signedHead !== undefined ? [String(signedHead)] : [])]);
    return JSON.parse(fs.readFileSync(wc(ch, bindingFile), 'utf8'));
  } finally {
    for (const file of [descriptorFile, bindingFile]) fs.rmSync(wc(ch, file), { force: true });
  }
}
app.post('/api/late-incoming/prepare', (req, res) => {
  let ch;
  try { ch = reqChannel(req); } catch (e) { return sendRouteError(res, e); }
  (async () => {
    const body = req.body || {};
    const descriptor = body.transferDescriptor;
    if (!descriptor || Number(descriptor.destinationChannelId) !== ch) {
      throw lateIncomingBadRequest(`late-incoming prepare needs { transferDescriptor } of a payment to channel ${ch}`);
    }
    const context = lateClaimContext(ch);
    const { starts, start } = await lateClaimStart(ch, context);
    if (!start) throw lateClaimStartNotAttested(ch, context, starts);
    const source = Number(descriptor.sourceChannelId);
    let sourceArtifact = body.sourceArtifact;
    if (!sourceArtifact) {
      if (!body.producerRequestId || !CHANNELS.includes(source)) {
        throw lateIncomingBadRequest('late-incoming prepare needs the sender\'s { sourceArtifact }, or { producerRequestId } when the source channel is served by this relay');
      }
      sourceArtifact = await producer.liveSendArtifact(source, String(body.producerRequestId));
    }
    // The CLI step shares the channel directory with every other CLI call.
    const binding = body.binding || await withLock(ch, () => proveLateRecipientBinding(ch, context, descriptor, body.signedHead));
    // The L1 head rule, before the heavy proof. The registered member set is read (once, at
    // the finalized block) only for a signed-head claim.
    let registered = null;
    const l1 = {
      finalBalanceStateH1: context.finalBalanceStateH1,
      registeredMemberSetCommitment: () => (registered = registered || context.registeredMemberSetCommitment()),
    };
    const recipientHead = lateIncomingHead.requireLateRecipientHead(
      lateIncomingHead.bindingClaimHead(binding, context.finalBalanceStateH1), l1);
    const { manager, materializer, closeIntentDigest, finalBalanceStateH1, finalizedSettledTxChain } = context;
    const out = await producer.livePrepareLateIncoming(ch, {
      closeIntentDigest, finalBalanceStateH1, finalizedSettledTxChain, startCommitment: start.commitment,
      descriptor, sourceArtifact, recipientBinding: binding,
      ...(recipientHead === 'signedHead' ? { registeredMemberSetCommitment: registered } : {}),
    });
    // The same rule on the statement that was actually proved: it is what L1 reads.
    const statement = out.prepared.statement;
    const proved = lateIncomingHead.requireLateRecipientHead(
      { headBalanceStateH1: statement.finalBalanceStateH1, signedHeadMemberSet: out.prepared.signedHeadMemberSet || null }, l1);
    if (proved !== recipientHead) throw new Error(`the daemon proved a ${proved} claim for a ${recipientHead} binding`);
    const file = wc(ch, `late_incoming_${statement.receiveNullifier}.json`);
    writePrivateJsonAtomic(file, { channel: ch, manager, materializer, closeIntentDigest, finalBalanceStateH1,
      finalizedSettledTxChain, startCommitment: start.commitment, recipientHead,
      ...(registered ? { registeredMemberSetCommitment: registered } : {}), preparedAt: Date.now(), prepared: out.prepared });
    return { statement, recipientHead, startCommitment: start.commitment, file: path.basename(file),
      ...(out.prepared.signedHeadMemberSet ? { signedHeadMemberSet: out.prepared.signedHeadMemberSet } : {}),
      alreadyClaimed: context.nullifierUsed(statement.receiveNullifier),
      next: `POST /api/late-incoming/claim?channel=${ch} { "nullifier": "${statement.receiveNullifier}" }` };
  })().then((out) => res.json(out)).catch((e) => sendRouteError(res, e));
});
app.post('/api/late-incoming/claim', (req, res) => {
  let ch;
  try { ch = reqChannel(req); } catch (e) { return sendRouteError(res, e); }
  withLock(ch, () => {
    const nullifier = String((req.body && req.body.nullifier) || '');
    if (!/^0x[0-9a-fA-F]{64}$/.test(nullifier)) throw lateIncomingBadRequest('late-incoming claim needs { nullifier } (0x + 64 hex)');
    const file = wc(ch, `late_incoming_${nullifier}.json`);
    if (!fs.existsSync(file)) throw lateIncomingBadRequest(`no prepared late incoming ${nullifier} for channel ${ch}: run /api/late-incoming/prepare first`);
    const prepared = JSON.parse(fs.readFileSync(file, 'utf8'));
    const context = lateClaimContext(ch);
    const { manager, materializer } = context;
    if (prepared.manager !== manager || prepared.materializer !== materializer) throw new Error('prepared late incoming names another settlement');
    const statement = prepared.prepared.statement;
    // Precise refusals instead of the materializer's one opaque `InvalidLateIncoming()`.
    if (context.nullifierUsed(statement.receiveNullifier)) {
      return { alreadyClaimed: true, statement, recipient: statement.recipient,
        howTo: 'this payment was already claimed on L1 (lateReceiveNullifierUsed); the recipient pulls the credit from the Manager' };
    }
    if (String(statement.closeIntentDigest).toLowerCase() !== String(context.closeIntentDigest).toLowerCase()) {
      throw Object.assign(new Error(`prepared late incoming ${nullifier} is for close ${statement.closeIntentDigest}, the channel's materialized close is ${context.closeIntentDigest}`), { status: 409 });
    }
    if (!context.isLateClaimStart(statement.previousBalanceCommitment)) {
      const error = new Error(
        `prepared late incoming ${nullifier} starts from ${statement.previousBalanceCommitment}, which is not a late-claim start on ` +
        `${materializer}: run /api/late-incoming/prepare again`);
      error.status = 409; error.code = 'LATE_CLAIM_START_NOT_ATTESTED';
      throw error;
    }
    const recipientHead = lateIncomingHead.requireLateRecipientHead(
      { headBalanceStateH1: statement.finalBalanceStateH1, signedHeadMemberSet: prepared.prepared.signedHeadMemberSet || null },
      { finalBalanceStateH1: context.finalBalanceStateH1, registeredMemberSetCommitment: context.registeredMemberSetCommitment });
    refuseRecentLateSend(prepared.claim, `late incoming claim ${nullifier}`);
    const { txHash, status } = sendMaterializerProofCall(materializer, manager, 'claimLateIncoming(address,bytes)', prepared.prepared.compactProof);
    writePrivateJsonAtomic(file, { ...prepared, claim: { txHash, status, sentAt: Date.now() } });
    return { txHash, status, statement, recipientHead, recipient: statement.recipient,
      howTo: 'the recipient pulls the credited amount from the Manager with its own wallet' };
  }).then((out) => res.json(out)).catch((e) => sendRouteError(res, e));
});


// GET /api/settlement?channel=N
app.get('/api/settlement', (req, res) => {
  try {
    const ch = reqChannel(req);
    res.json(JSON.parse(fs.readFileSync(wc(ch, 'settlement.json'), 'utf8')));
  } catch (e) { res.status(404).json({ error: 'no settlement deployed yet' }); }
});

// GET /api/pw-payout-receipt?channel=N
// The current burn's payout proof plus the two files `pw-finalize` reads beside it. Once the
// proof's anchor is finalized on L1 the receipt is self-sufficient: the burner can run
// `ROLLUP=<rollup> channel_member pw-finalize <rpc>` (forge + contracts/script and an L1 key
// needed) in a directory holding these three files, without this relay (2026-11-09, item B).
// 404 until the relay has proved the payout; the proof needs the relay's private balance state.
app.get('/api/pw-payout-receipt', (req, res) => {
  let ch;
  try { ch = reqChannel(req); } catch (e) { return sendRouteError(res, e); }
  try {
    const artifacts = require('../../api/lib/partial-withdrawal-live').savedPayoutArtifacts(ch);
    if (!artifacts) return res.status(404).json({ error: 'no proved payout for the current burn yet' });
    const read = (name) => JSON.parse(fs.readFileSync(wc(ch, name), 'utf8'));
    res.json({
      schemaVersion: 1,
      chainId: relayChainId(),
      rollup: rollupOf(ch),
      howTo: 'put the three files in an empty directory and run: ROLLUP=<rollup> channel_member pw-finalize <rpc_url> (needs forge, contracts/script/RunPartialWithdrawalPayout.s.sol and your L1 key)',
      files: { 'pw_artifacts.json': artifacts, 'pw_producer.json': read('pw_producer.json'), 'burn_cosigned.json': read('burn_cosigned.json') },
    });
  } catch (e) { sendRouteError(res, e); }
});

// POST /api/pw-finalize?channel=N
// Step 2 of a partial withdrawal: prove its payout, publish the validity batch it is anchored at,
// and credit it on the rollup (hosting/wallet/pw-settlement.js). On a public chain the relay runs
// these steps in the background from the burn on; this answers where it is.
app.post('/api/pw-finalize', (req, res) => {
  if (!requireCapability(res, 'partialWithdrawal', 'Withdrawal (burn and settle on L1)')) return;
  const ch = reqChannel(req);
  const active = findActiveTicket(ch, 'partial_withdrawal');
  if (active && active.status === 'claim_pending') return res.json({ ok: true, claim: active.params.claim });
  if (!isDevnet()) {
    if (!active) return res.status(404).json({ error: 'no partial withdrawal to settle on this channel' });
    pwSettlement.start(ch);
    return res.status(202).json({ settling: true, ticket: active });
  }
  if (!active) return res.status(404).json({ error: 'no partial withdrawal to settle on this channel' });
  pwSettlement.settleNow(ch).then((ticket) => {
    res.json({ ok: true, claim: (ticket && ticket.params && ticket.params.claim) || null });
  }).catch((e) => sendRouteError(res, e));
});

// The receiver pulls the credited amount through MetaMask; verify that exact mined call.
app.post('/api/pw-claim-confirm', (req, res) => {
  const ch = reqChannel(req);
  const hash = String(req.body && req.body.txHash || '');
  const awaitsPull = t => t.type === 'partial_withdrawal' && t.status === 'claim_pending' && t.params.claim;
  const sh = (...args) => require('../../api/lib/cli').sh(...args);
  const rpc = (method, arg) => JSON.parse(sh('cast', ['rpc', method, arg, '--rpc-url', RPC]));
  // The wallet reports the pull mined from ITS node; this relay's load-balanced RPC can answer from
  // a backend a block or two behind (Sepolia, 2026-11-26: the confirm came back "not mined yet"
  // for a pull already in block 12218788). Wait for this RPC to see it before refusing. The wait
  // runs BEFORE the channel lock is taken: the route is open, and a caller naming any unknown
  // hash would otherwise hold the lock (every send of the channel waits) for a minute a request.
  (async () => {
    if (!/^0x[0-9a-fA-F]{64}$/.test(hash) || !readTickets(ch).some(awaitsPull)) return null;
    let receipt = rpc('eth_getTransactionReceipt', hash);
    for (let attempt = 0; !receipt && attempt < 12; attempt++) {
      await new Promise(resolve => setTimeout(resolve, 5000));
      receipt = rpc('eth_getTransactionReceipt', hash);
    }
    return receipt;
  })().then(receipt => withLock(ch, async () => {
    // H5-03: several settled payouts may await their recipients; the pull names its own below.
    const pending = readTickets(ch).filter(awaitsPull);
    // A successful confirmation can lose its response. A retry must return that same completion,
    // even if a subsequent withdrawal has started, without modifying the new ticket.
    const done = readTickets(ch).concat(readHistory(ch)).find(t => t.type === 'partial_withdrawal'
      && t.status === 'settle_done' && t.steps && t.steps.claim
      && String(t.steps.claim.txHash).toLowerCase() === hash.toLowerCase());
    if (done && /^0x[0-9a-fA-F]{64}$/.test(hash)) return res.json({ok:true});
    if (!pending.length) throw new Error('no pending wallet payout');
    if (!/^0x[0-9a-fA-F]{64}$/.test(hash)) throw new Error('invalid payout transaction hash');
    if (!receipt) throw new Error('wallet payout is not mined yet');
    const tx = rpc('eth_getTransactionByHash', hash);
    const block = JSON.parse(sh('cast', ['rpc', 'eth_getBlockByNumber', receipt.blockNumber, 'false', '--rpc-url', RPC]));
    let ticket = null, mismatch = null;
    for (const candidate of pending) {
      try { require('../../node/common/partial-withdrawal-pull').verifyPull(candidate.params.claim, tx, receipt, block); ticket = candidate; break; }
      catch (e) { mismatch = e; }
    }
    if (!ticket) throw mismatch;
    ticket.status = 'settle_done'; ticket.steps.claim = { completedAt: Date.now(), txHash: hash }; upsertTicket(ch, ticket);
    res.json({ ok: true });
  })).catch(e => res.status(409).json({ error: e.message }));
});

// ─── Ticket endpoints ────────────────────────────────────────────────────────────────────────

app.get('/api/tickets', (req, res) => {
  const ch = reqChannel(req);
  res.json(readTickets(ch));
});

// Processed (terminal) tickets — deposits AND withdrawals — most recent first. Merges the durable
// history log with any terminal tickets still lingering in tickets.json (within TTL), deduped by id.
app.get('/api/tickets/history', (req, res) => {
  const ch = reqChannel(req);
  const hist = readHistory(ch);
  const seen = new Set(hist.map(t => t.id));
  const recent = readTickets(ch).filter(t => isTerminal(t) && !seen.has(t.id));
  const merged = hist.concat(recent).sort((a, b) => (a.archivedAt || a.updatedAt || 0) - (b.archivedAt || b.updatedAt || 0));
  res.json(merged.reverse());
});

// A deposit TICKET is a client-side recovery note, not an authority. Its `amount`/`depositor`/
// `tokenIndex` are DISPLAY ONLY and are never forwarded anywhere: `/api/import-deposit` accepts
// exactly { recipientSlot, txHash } and the CLI reads the real economics from the transaction's
// on-chain `Deposited` log. `tokenIndex` is normalized to a small non-negative integer (or dropped)
// purely so the pending/history UI can label an ERC-20 deposit instead of assuming ETH.
app.post('/api/ticket/deposit', (req, res) => {
  const ch = reqChannel(req);
  // SECURITY: the stored ticket is shown to every user of the channel. `depositTicketParams`
  // admits one shape per field, so no markup or oversized value can be stored through this route.
  const params = depositTicketParams(req.body);
  if (!params) return res.status(400).json({ error: 'needs { amount: decimal base units, depositor: 0x address, txHash: 0x 32-byte hash, recipientSlot }' });
  const { txHash } = params;
  const known = readTickets(ch).concat(readHistory(ch)).find(t => t.type === 'deposit'
    && t.params && String(t.params.txHash).toLowerCase() === txHash.toLowerCase());
  if (known) return res.json(known);
  // H5-04: one pending deposit ticket per DEPOSITOR. A channel-wide test let one unauthenticated
  // request (any well-formed hash) stop every other user's deposit through the wallet for good.
  const existing = readTickets(ch).find(t => t.type === 'deposit' && !isTerminal(t)
    && String(t.params.depositor).toLowerCase() === params.depositor.toLowerCase());
  if (existing) return res.status(409).json({ error: 'deposit already pending', ticket: existing });
  const ticket = upsertTicket(ch, {
    id: 'dep_' + crypto.randomUUID(),
    type: 'deposit',
    status: 'l1_done',
    createdAt: Date.now(),
    updatedAt: Date.now(),
    params,
    steps: { l1: { completedAt: Date.now(), txHash }, import: null },
  });
  res.json(ticket);
});

// Static wallet files. Development serves wallet-live.html + wallet-worker.js straight from
// hosting/wallet (ROOT). A public-chain relay MUST serve an explicit public directory instead
// (RELAY_PUBLIC_DIR, e.g. hosting/wallet/public with index.html): ROOT also holds server code and,
// on a host that ran the older EC2 relay, its channel work directory — never publish those.
const PUBLIC_DIR = process.env.RELAY_PUBLIC_DIR ? path.resolve(process.env.RELAY_PUBLIC_DIR) : null;
// A deployment's public directory serves the wallet as its index page; the dev tree serves the file.
const ENTRY_PAGE = PUBLIC_DIR ? '/' : '/wallet-live.html';
if (!PUBLIC_DIR && !isDevnet()) {
  console.error(`RELAY_PUBLIC_DIR is required on chain ${relayChainId()}: refusing to publish ${ROOT}`);
  process.exit(1);
}
// The wasm package: content-addressed and immutable under /pkg/<id>/ (see pkg-assets.js), with the
// unversioned files still served for anything that asks for them directly.
const PKG_DIR = process.env.RELAY_PKG_DIR ? path.resolve(process.env.RELAY_PKG_DIR) : path.join(REPO, 'pkg');
app.use('/pkg', require('./pkg-assets').pkgAssets(PKG_DIR, express.static));
app.use('/pkg', express.static(PKG_DIR));
app.use(express.static(PUBLIC_DIR || ROOT, { index: ['index.html', 'wallet-live.html'] }));

// TLS: a deployment passes its certificate (TLS_CERT/TLS_KEY, e.g. Let's Encrypt); development falls
// back to the repo's self-signed pair.
const opts = {
  key: fs.readFileSync(process.env.TLS_KEY || path.join(REPO, 'self_certs', 'key.pem')),
  cert: fs.readFileSync(process.env.TLS_CERT || path.join(REPO, 'self_certs', 'cert.pem')),
};
// DURABLE membership across restarts (matches the EC2 relay): a restart does NOT wipe registered
// delegates / their slots. Pass RESET_CHANNELS=1 to deliberately start brand-new channels.
const RESET = process.env.RESET_CHANNELS === '1';
for (const ch of CHANNELS) {
  fs.mkdirSync(chDir(ch), { recursive: true });
  if (RESET) {
    fs.rmSync(wc(ch, 'cli_state.json'), { force: true });
    fs.rmSync(wc(ch, 'channel_snapshot.json'), { force: true });
    fs.rmSync(wc(ch, 'settlement.json'), { force: true });
    fs.rmSync(wc(ch, 'last_burn.json'), { force: true });
    fs.rmSync(wc(ch, 'pw_auth.json'), { force: true });
    fs.rmSync(wc(ch, 'pw_submit.json'), { force: true });
    fs.rmSync(wc(ch, TICKET_FILE), { force: true });
  }
}

// detail2 §F-1 deposit backing, REAL on-chain (no simulation): a local anvil chain really escrows
// each channel's deposit, the Rust witness is reconciled against the on-chain depositHashChain, and
// the channel's balance proof is built from THAT deposit. Each channel gets its OWN IntmaxRollup so
// its deposit is the first on that contract (prev hash 0). Done ONCE per channel (~40s each); the
// cached backing persists across relay restarts, so this only runs on the very first launch.
const RPC = process.env.RPC || 'http://127.0.0.1:8545';
installBrowserClaimRoutes(app, { reqChannel, wc, rollupOf, cli, rpc: RPC });
const ANVIL0 = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const sh = (bin, args, o) => execFileSync(bin, args, { encoding: 'utf8', ...o });
const rpcUp = () => { try { sh('cast', ['block-number', '--rpc-url', RPC], { stdio: 'pipe' }); return true; } catch (e) { return false; } };

function ensureAnvil() {
  if (rpcUp()) return;
  console.log('  starting local anvil (Prague)…');
  spawn('anvil', ['--hardfork', 'prague', '--code-size-limit', '50000'], { stdio: 'ignore', detached: true }).unref();
  for (let i = 0; i < 60 && !rpcUp(); i++) { try { sh('sleep', ['0.5']); } catch (e) {} }
  if (!rpcUp()) { console.error('anvil did not come up on ' + RPC); process.exit(1); }
}
function deployRollup() {
  // --slow: concurrent tx submission hangs forge's broadcaster indefinitely against a local
  // anvil in this environment (observed: it stalls forever right after the local simulation,
  // before sending anything, regardless of anvil's mining mode). Sending and confirming one
  // transaction at a time avoids it.
  const out = sh('forge', ['script', 'script/Deploy.s.sol', '--rpc-url', RPC, '--private-key', ANVIL0, '--broadcast', '--slow', '--code-size-limit', '50000'], { cwd: process.env.CONTRACTS_DIR || path.join(REPO, 'contracts'), env: { ...process.env, WALLET_VALIDITY_CONFIG: require('../../api/lib/wallet-l1').deploymentConfig() } });
  const m = out.match(/IntmaxRollup\s*:\s*(0x[0-9a-fA-F]{40})/);
  if (!m) { console.error('could not parse IntmaxRollup address from forge output'); process.exit(1); }
  return m[1];
}

const needBacking = CHANNELS.filter((ch) =>
  !['channel_backing.json', 'channel_attestation.bin', 'balance_vd.bin'].every((f) => fs.existsSync(wc(ch, f)))
);
async function bootstrapBacking() {
  if (!isDevnet()) {
    // A public chain never gets the devnet bootstrap: its rollup, backing and settlement are
    // provisioned by the operator (setup-backing, then hosting/wallet/bootstrap-real-chain.js).
    if (needBacking.length) {
      throw new Error(`channels ${needBacking.join(', ')} have no deposit backing on chain ${relayChainId()}; `
        + 'provision them with `SETUP_BACKING_EMPTY_GENESIS=1 channel_member setup-backing` (no deposit: off chain 31337 the '
        + 'rollup refuses deposits, DepositsNotOpen, until the first settlement manager is registered) and then '
        + 'hosting/wallet/bootstrap-real-chain.js, as hosting/wallet/rebuild-public-rollup.sh does');
    }
    // On a verified rollup the block producer starts with its resident validity prover, which
    // publishes the producer's history when a withdrawal is settled.
    checkSettlementReadiness((rollup) => {
      try {
        require('../../api/lib/wallet-l1').configure(rollup);
        producer.enableLocalValidity();
        validityConfigured = true;
      } catch (e) { console.error(`validity prover not configured: ${e.message || e}`); }
    });
    return;
  }
  if (!needBacking.length) {
    require('../../api/lib/wallet-l1').configure(rollupOf(CHANNELS[0]));
    return;
  }
  console.log(`Setting up REAL on-chain deposit backing (one-time) for channels: ${needBacking.join(', ')}…`);
  ensureAnvil();
  // ONE IntmaxRollup shared by every channel. The block producer is shared too and journals ONE
  // L1 deposit sequence (`deposit_index` must be consecutive), so per-channel rollups — each
  // restarting its on-chain deposit index at 0 — could never all be adopted: the second channel's
  // backing deposit (on-chain index 0) was refused with "producer expects N". A shared rollup
  // keeps the on-chain and producer sequences identical; reuse the address an already-backed
  // channel recorded so a partial bootstrap resumes onto the same contract.
  let addr = null;
  for (const ch of CHANNELS) {
    const f = wc(ch, 'channel_backing.json');
    if (fs.existsSync(f)) { addr = JSON.parse(fs.readFileSync(f, 'utf8')).rollup || null; if (addr) break; }
  }
  if (!addr) {
    const binding = path.join(WORK, 'producer', 'wallet-l1.json');
    if (fs.existsSync(binding)) addr = JSON.parse(fs.readFileSync(binding, 'utf8')).rollup;
  }
  if (!addr) { console.log('  deploying the shared IntmaxRollup…'); addr = deployRollup(); }
  require('../../api/lib/wallet-l1').configure(addr);
  // The genesis deposit must be proved with the SAME identity the block producer will journal
  // for it: `Deposit::nullifier()` hashes the deposit index and the INTMAX block number, and
  // that nullifier is the leaf pushed onto `settled_tx_chain`. Read both from the producer
  // before the deposit exists — `add_deposit` assigns `deposit_counts` and `block_number + 1`.
  // `setup-backing` proves its genesis against a FRESH witness generator, i.e. as the
  // producer's very first block, so only ONE channel per producer can carry a funded genesis
  // deposit: it is journaled right after it is proved (`journalBackingDeposit`), before anything
  // else can consume that slot. Every further channel gets an EMPTY genesis (no deposit, fund 0,
  // settle chain 0 — the bare initial proof, which the live balance binds to trivially) and is
  // funded through ordinary deposit imports, whose indices then follow the shared sequence.
  const producerStatus = await producer.status();
  const fundedGenesisDone = CHANNELS.some((ch) => {
    const f = wc(ch, 'channel_backing.json');
    return fs.existsSync(f) && !!JSON.parse(fs.readFileSync(f, 'utf8')).deposit_tx;
  });
  for (const [i, ch] of needBacking.entries()) {
    const deferred = fundedGenesisDone || i > 0;
    const env = deferred ? { SETUP_BACKING_EMPTY_GENESIS: '1' } : {
      SETUP_BACKING_DEPOSIT_INDEX: String(producerStatus.nextDepositIndex),
      SETUP_BACKING_INTMAX_BLOCK_NUMBER: String(Number(producerStatus.blockNumber) + 1),
    };
    console.log(`  channel ${ch}: IntmaxRollup @ ${addr} — setup-backing (${deferred ? 'empty genesis, funded by imports' : 'real ETH deposit + balance proof, ~30s'})…`);
    cli(ch, ['setup-backing', RPC, addr], env);
    if (!deferred) await journalBackingDeposit(ch);
  }
}

const http = require('http');
// Plain-HTTP API listener (cluster peers use it). RELAY_HTTP_PORT overrides it; 0 disables it.
const HTTP_PORT = process.env.RELAY_HTTP_PORT !== undefined && process.env.RELAY_HTTP_PORT !== ''
  ? Number(process.env.RELAY_HTTP_PORT) : PORT + 1;
if (!Number.isInteger(HTTP_PORT) || HTTP_PORT < 0 || HTTP_PORT > 65535) throw new Error('invalid RELAY_HTTP_PORT');
// Optional listener that only redirects to HTTPS (a public host's port 80).
const REDIRECT_PORT = process.env.RELAY_HTTP_REDIRECT_PORT ? Number(process.env.RELAY_HTTP_REDIRECT_PORT) : 0;
if (!Number.isInteger(REDIRECT_PORT) || REDIRECT_PORT < 0 || REDIRECT_PORT > 65535) throw new Error('invalid RELAY_HTTP_REDIRECT_PORT');

// Sync throws inside a handler (e.g. `reqChannel` on an unknown channel) answer as JSON with the
// error's status instead of Express's HTML 500 page.
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  console.error(err && err.message ? err.message : err);
  res.status(err && err.status ? err.status : 500).json({ error: String((err && err.message) || err) });
});

// Stop the block producer with the relay. An orphaned daemon keeps the producer journal locked
// (while it builds its circuits it reads no input, so it does not see the relay go), and the next
// relay could not start one. systemd stops the whole unit anyway; a plain kill did not.
for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, () => { producer.stop(); process.exit(0); });

bootstrapBacking().then(() => {
  // After backing exists (verification reads channel_backing.json's rollup).
  loadTokenManifests(RPC);
  https.createServer(opts, app).listen(PORT, '0.0.0.0', () => {
    console.log(`wallet relay on https://localhost:${PORT}${ENTRY_PAGE}  (channels ${CHANNELS.join(', ')})`);
  });
  if (HTTP_PORT) {
    http.createServer(app).listen(HTTP_PORT, '0.0.0.0', () => {
      console.log(`wallet relay (HTTP) on http://localhost:${HTTP_PORT}${ENTRY_PAGE}`);
    });
  }
  if (REDIRECT_PORT) {
    http.createServer((req, res) => {
      res.writeHead(301, { Location: 'https://' + String(req.headers.host || '').replace(/:\d+$/, '') + req.url });
      res.end();
    }).listen(REDIRECT_PORT, '0.0.0.0', () => console.log(`HTTP -> HTTPS redirect on :${REDIRECT_PORT}`));
  }
  if (cluster) {
    for (const ch of CHANNELS) cluster.watch(ch);
    cluster.startWatchdog();
  }
  // Start the block producer and open every channel's live balance now rather than on the first
  // request: loading a live balance builds its circuits, which takes minutes on a small host, and
  // a public-chain relay never touches either during bootstrap, so the first browser join after
  // every restart used to wait that long. Requests queue behind the warm-up.
  const warmStart = Date.now();
  const seconds = () => Math.round((Date.now() - warmStart) / 1000);
  (async () => {
    await producer.status();
    console.log(`block producer ready (${seconds()}s)`);
    for (const ch of CHANNELS) {
      if (!producer.liveSnapshotExists(ch)) continue;
      await producer.liveStatus(ch);
      console.log(`channel ${ch} live balance ready (${seconds()}s)`);
      // A channel whose joins predate the producer's record adoption catches up here, under its
      // lock, from its committed head.
      await withLock(ch, async () => {
        const snapshot = JSON.parse(fs.readFileSync(wc(ch, 'channel_snapshot.json'), 'utf8'));
        if (await registeredRecordBehind(ch, snapshot)) {
          await flushPublishedHead(ch);
          await producer.adoptDelegateJoin(snapshot.record, snapshot.state);
          console.log(`channel ${ch}: the producer's registered record now includes ${snapshot.record.delegateCount} delegates`);
        }
      }).catch(e => console.error(`channel ${ch}: registered record catch-up failed:`, e && e.message ? e.message : e));
    }
  })().catch((e) => console.error('block producer warm-up failed:', e && e.message ? e.message : e));
  // Public chain: consume the rollup's deposits in order from now on, whoever is online. Deposits
  // that reach the rollup directly are still imported while new ones are not offered: they are on
  // L1 either way, and imported they stay spendable in the channel.
  if (!isDevnet()) {
    depositSequencer.start(withLock);
    pwSettlement.resumeAll(CHANNELS);
    // Withdrawals are offered while the operator can fund their settlement; follow its balance.
    const refreshFunding = () => checkSettlementFunding().catch(() => {});
    refreshFunding();
    setInterval(refreshFunding, 60 * 1000).unref();
  }
  // Land any inter-channel transfer whose sender vanished: once at startup, then periodically.
  sweepPendingInterTransfers().finally(() => setInterval(() => { sweepPendingInterTransfers(); }, INTER_RESUME_MS).unref());
}).catch((e) => {
  console.error('backing bootstrap failed:', e.stderr ? String(e.stderr) : (e.message || e));
  process.exit(1);
});
