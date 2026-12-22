const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const { spawn } = require('child_process');

const REPO = path.resolve(__dirname, '..', '..');
const WORK = process.env.INTMAX_WORK_DIR || path.join(REPO, 'wallet-live-work');
const BIN = process.env.BLOCK_PRODUCER_BIN ||
  path.join(REPO, 'target', 'release', 'block_producer_service');
const JOURNAL = process.env.BLOCK_PRODUCER_JOURNAL ||
  path.join(WORK, 'producer', 'journal.json');
const ARITIES = process.env.BLOCK_PRODUCER_ARITIES || '2,4,8,16';
// Durable per-channel live-balance snapshots. Always on: the daemon is the sole base-state
// authority (checkpoint handoff), so the API never runs without the live spine.
const LIVE_ROOT = process.env.LIVE_BALANCE_ROOT || path.join(WORK, 'producer', 'live');
// Resident validity prover + L1 read-back. All-or-nothing per the daemon's own `requires`
// contract; enabled by setting VALIDITY_SNAPSHOT (plus the L1 vars) in the environment.
const VALIDITY_SNAPSHOT = process.env.VALIDITY_SNAPSHOT || '';
const VALIDITY_PROVER = process.env.VALIDITY_PROVER || '';
const L1_ROLLUP = process.env.L1_ROLLUP || '';
const L1_ROLLUP_RUNTIME_CODE_HASH = process.env.L1_ROLLUP_RUNTIME_CODE_HASH || '';
const L1_CHAIN_ID = process.env.L1_CHAIN_ID || '';
const L1_CONFIRMATIONS = process.env.L1_CONFIRMATIONS || '';

let localValidity = null;
let localValidityActive = false;
let activation = null;
function enableLocalValidity() {
  if (!localValidity) throw new Error('local validity is not configured');
  if (!activation) activation = (async () => {
    while (pending.length) await new Promise(resolve => setTimeout(resolve, 20));
    if (child) {
      const previous = child; child = null;
      await new Promise(resolve => { previous.once('exit', resolve); previous.kill(); });
    }
    localValidityActive = true;
  })();
  return activation;
}
function configureLocalValidity(config) {
  if (child || pending.length) throw new Error('configure validity before starting the producer');
  localValidity = config;
}

// H1-C1: the daemon checks every channel head against ONE deployment digest only when it is
// started with --l1-chain-id and --l1-rollup; unpinned it admits any nonzero word, and one head of
// another deployment then makes the journal unstartable for good. So the launcher ALWAYS names the
// deployment: from the validity configuration, the L1_* environment, or this host's own chain id
// and channel backing. Without one the daemon is not started at all.
// DEPENDENCY: the daemon must accept the two flags without --validity-snapshot (the Rust-side
// change that removes `requires = "validity_snapshot"` from them); an older binary exits at
// argument parsing.
function deploymentArgs() {
  let chainId = localValidity ? String(localValidity.chainId || 31337) : L1_CHAIN_ID;
  let rollup = localValidity ? localValidity.rollup : L1_ROLLUP;
  if (!chainId || !rollup) {
    const cli = require('./cli');
    if (!chainId) chainId = String(cli.chainId());
    for (const ch of cli.CHANNELS) {
      if (rollup) break;
      try { rollup = cli.rollupOf(ch); } catch (e) { /* this channel has no backing yet */ }
    }
  }
  if (!/^[1-9][0-9]*$/.test(String(chainId)) || !/^0x[0-9a-fA-F]{40}$/.test(String(rollup))) {
    throw new Error('the block producer is not started without its deployment (L1 chain id and IntmaxRollup address): '
      + 'configure validity publication, set L1_CHAIN_ID and L1_ROLLUP, or provision a channel backing first');
  }
  return ['--l1-chain-id', String(chainId), '--l1-rollup', String(rollup)];
}

function daemonArgs() {
  if (localValidity && localValidityActive) {
    // Off the devnet the daemon reads L1 only at the RPC's finalized head; the confirmation depth
    // exists for the devnet's unfinalized escape.
    const chainId = String(localValidity.chainId || 31337);
    return ['--journal', JOURNAL, '--supported-user-counts', ARITIES, '--live-root', LIVE_ROOT,
      '--validity-snapshot', localValidity.snapshot, '--validity-prover', localValidity.prover,
      '--l1-rpc-url', localValidity.rpc, '--l1-chain-id', chainId, '--l1-rollup', localValidity.rollup,
      '--l1-rollup-runtime-code-hash', localValidity.codeHash,
      ...(chainId === '31337' ? ['--l1-confirmations', '1'] : [])];
  }
  const args = ['--journal', JOURNAL, '--supported-user-counts', ARITIES, '--live-root', LIVE_ROOT];
  if (process.env.INTMAX_REGEV_TEST_PROOFS === '1') args.push('--regev-test-proofs');
  if (VALIDITY_SNAPSHOT) {
    if (!VALIDITY_PROVER || !L1_ROLLUP || !L1_ROLLUP_RUNTIME_CODE_HASH || !L1_CHAIN_ID) {
      throw new Error(
        'VALIDITY_SNAPSHOT requires VALIDITY_PROVER, L1_ROLLUP, ' +
        'L1_ROLLUP_RUNTIME_CODE_HASH and L1_CHAIN_ID (the daemon refuses a partial ' +
        'validity/L1 deployment configuration)'
      );
    }
    args.push(
      '--validity-snapshot', VALIDITY_SNAPSHOT,
      '--validity-prover', VALIDITY_PROVER,
      '--l1-rpc-url', process.env.RPC || 'http://127.0.0.1:8545',
      '--l1-chain-id', L1_CHAIN_ID,
      '--l1-rollup', L1_ROLLUP,
      '--l1-rollup-runtime-code-hash', L1_ROLLUP_RUNTIME_CODE_HASH,
    );
    if (L1_CONFIRMATIONS) args.push('--l1-confirmations', L1_CONFIRMATIONS);
  } else {
    args.push(...deploymentArgs());
  }
  return args;
}

function liveSnapshotPath(channelId) {
  return path.join(LIVE_ROOT, `channel-${channelId}`, 'balance.snapshot');
}

function liveSnapshotExists(channelId) {
  return fs.existsSync(liveSnapshotPath(channelId));
}

let child = null;
let pending = [];

function failPending(error) {
  const waiters = pending;
  pending = [];
  for (const waiter of waiters) waiter.reject(error);
}

function start() {
  if (child && child.exitCode === null && !child.killed) return child;
  fs.mkdirSync(path.dirname(JOURNAL), { recursive: true, mode: 0o700 });
  child = spawn(BIN, daemonArgs(), {
    stdio: ['pipe', 'pipe', 'pipe'],
    // The keyless producer needs no L1 wallet environment. In particular, do not copy keystore
    // passwords or legacy raw-key variables into a process that cannot use them.
    env: {
      PATH: process.env.PATH || '',
      RUST_BACKTRACE: process.env.RUST_BACKTRACE || '0',
    },
  });
  // Every handler below is bound to THIS child: a late 'exit' or a buffered response line from a
  // previous (crashed or stopped) daemon must never reject or answer the waiters of its successor.
  const proc = child;
  proc.stderr.setEncoding('utf8');
  proc.stderr.on('data', chunk => process.stderr.write(`[block-producer] ${chunk}`));
  // A write to a daemon that just died fails with EPIPE: its waiter is rejected by the write
  // callback and the 'exit' handler below. Unhandled, the stream error would crash the relay.
  proc.stdin.on('error', () => {});
  proc.on('error', error => {
    if (child !== proc) return;
    failPending(error);
    child = null;
  });
  proc.on('exit', (code, signal) => {
    if (child !== proc) return;
    failPending(new Error(`block producer exited (code=${code}, signal=${signal || 'none'})`));
    child = null;
  });

  const lines = readline.createInterface({ input: proc.stdout, crlfDelay: Infinity });
  lines.on('line', line => {
    if (child !== proc) return;
    const waiter = pending.shift();
    if (!waiter) {
      failPending(new Error('block producer emitted an unsolicited response'));
      return;
    }
    let response;
    try {
      response = JSON.parse(line);
    } catch (error) {
      waiter.reject(new Error(`invalid block-producer JSON response: ${error.message}`));
      return;
    }
    if (!response || response.ok !== true) {
      const code = response && response.error && response.error.code;
      const message = response && response.error && response.error.message;
      const error = new Error(`block producer rejected request${code ? ` [${code}]` : ''}: ${message || line}`);
      error.code = code || 'producer_error';
      waiter.reject(error);
      return;
    }
    waiter.resolve(response.result);
  });
  return child;
}

// A daemon request that never answers (hung prover, deadlocked journal) must not park a channel
// lock forever: after INTMAX_PRODUCER_TIMEOUT_MS (default 20 min, the longest honest proving
// round) the daemon is killed, every waiter is rejected, and the next request respawns it.
const EXECUTE_TIMEOUT_MS = Math.max(1000, parseInt(process.env.INTMAX_PRODUCER_TIMEOUT_MS || '1200000', 10) || 1200000);

function execute(command) {
  if (activation) return activation.then(() => executeNow(command));
  return executeNow(command);
}
function executeNow(command) {
  const timeoutMs = localValidityActive ? Math.max(EXECUTE_TIMEOUT_MS, 3_600_000) : EXECUTE_TIMEOUT_MS;
  return new Promise((resolve, reject) => {
    const proc = start();
    const waiter = { resolve: null, reject: null };
    const timer = setTimeout(() => {
      if (!pending.includes(waiter)) return;
      const error = new Error(`block producer did not answer ${command.command} within ${timeoutMs} ms; daemon killed`);
      error.code = 'producer_timeout';
      if (child === proc) { child = null; failPending(error); try { proc.kill('SIGKILL'); } catch (e) { /* gone */ } }
      else reject(error);
    }, timeoutMs);
    timer.unref();
    waiter.resolve = (v) => { clearTimeout(timer); resolve(v); };
    waiter.reject = (e) => { clearTimeout(timer); reject(e); };
    pending.push(waiter);
    proc.stdin.write(`${JSON.stringify(command)}\n`, error => {
      if (!error) return;
      const index = pending.indexOf(waiter);
      if (index !== -1) pending.splice(index, 1);
      waiter.reject(error);
    });
  });
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
}

function stableRequestId(kind, body) {
  // JSON object insertion order is a transport detail. Hash a recursively sorted encoding so a
  // crash retry with the same semantic request cannot acquire a different producer id merely
  // because an HTTP client reordered keys.
  const digest = crypto.createHash('sha256').update(canonicalJson(body)).digest('hex');
  return `${kind}:${digest}`;
}

function status() {
  return execute({ command: 'status' });
}

function register(snapshot, requestId) {
  return execute({
    command: 'register',
    requestId: requestId || stableRequestId('register', snapshot),
    snapshot,
  });
}

function postDeposit(deposit, requestId) {
  return execute({
    command: 'postDeposit',
    requestId: requestId || stableRequestId('deposit', deposit),
    deposit,
  });
}

// Several consecutive L1 deposits sealed in ONE keyless producer block (hunt-2 "dust": one block
// per deposit let K one-wei deposits put K L1 posting rounds in front of the next channel block).
// The daemon reconciles every leaf exactly as `postDeposit` does.
function postDepositBatch(deposits, requestId) {
  return execute({
    command: 'postDepositBatch',
    requestId: requestId || stableRequestId('deposit-batch', deposits),
    deposits,
  });
}

// The block producer admits no block of a channel that has EXITED on L1: IntmaxRollup refuses
// every post of it for good, and one such journaled block stops every later block of every channel
// (lib/producer-admission.js). A request the producer already holds is a replay of a committed
// block (crash recovery, destination credit) and must still answer with its receipt, so the
// refusal applies only to a state the producer's head has not reached.
async function refuseBlockOfExitedChannel(signedState, { producerStatus = status, admission = require('./producer-admission') } = {}) {
  const channelId = Number(signedState && signedState.channelId);
  if (!Number.isSafeInteger(channelId) || channelId <= 0) return;
  let refusal = null;
  try { admission.assertAdmissible(channelId, 'post'); }
  catch (error) {
    if (!error || error.code !== 'PRODUCER_ADMISSION_CHANNEL_EXITED') throw error;
    refusal = error;
  }
  // H4-06: nor a block of a frozen channel that cannot reach L1 inside its post window. A block
  // the producer already holds (a replay) is answered as before.
  if (!refusal && typeof admission.assertQueueDrains === 'function') {
    try { await admission.assertQueueDrains(channelId, 'post', producerStatus); }
    catch (error) { refusal = error; }
  }
  if (!refusal) return;
  const head = ((await producerStatus()).channelHeads || []).find(h => Number(h.channelId) === channelId);
  const version = signedState.balanceState && signedState.balanceState.stateVersion;
  const alreadyJournaled = head && (String(head.stateDigest).toLowerCase() === String(signedState.digest).toLowerCase()
    || (version !== undefined && BigInt(head.stateVersion) >= BigInt(version)));
  if (!alreadyJournaled) throw refusal;
}

async function postInterChannel(signedState, debitPayload, descriptor, requestId) {
  await refuseBlockOfExitedChannel(signedState);
  const body = { signedState, debitPayload, descriptor };
  return execute({
    command: 'postInterChannel',
    requestId: requestId || stableRequestId('inter', body),
    ...body,
  });
}

function prepareCloseFunding(signedState, plan, requestId) {
  const body = { signedState, plan };
  return execute({
    command: 'prepareCloseFunding',
    requestId: requestId || stableRequestId('close-funding-stage-v2', body),
    ...body,
  });
}

// Permanent compatibility tombstone. The old command authoritatively committed a terminal block
// before its validity proof reached finalized L1 state. Keeping a local throw is intentional: an
// older daemon must not turn a rolling JS deployment into an immediate-commit bypass.
async function postCloseFunding() {
  const error = new Error(
    'postCloseFunding is retired: stage with prepareCloseFunding and commit only through acknowledgeValidity',
  );
  error.code = 'immediate_close_funding_retired';
  throw error;
}

function syncOffchainHeads(signedStates, requestId) {
  return execute({
    command: 'syncOffchainHeads',
    requestId: requestId || stableRequestId('sync', signedStates),
    signedStates,
  });
}

// A delegate join changed the channel's record; the producer's registered record follows it once
// the joined head is committed (the producer verifies the join is delegates appended at the
// boundary with the sig-cluster unchanged, and the head is N-of-N signed under the new record).
function adoptDelegateJoin(record, signedState, requestId) {
  return execute({
    command: 'adoptDelegateJoin',
    requestId: requestId || stableRequestId('delegate-join', { record, signedState }),
    record,
    signedState,
  });
}

// ---- validity (exposed per the handoff: the launcher passes config, the API can drive it) ----

function validityStatus() {
  return execute({ command: 'validityStatus' });
}

function proveValidity(requestId) {
  return execute({ command: 'proveValidity', requestId });
}

function validityArtifact() {
  return execute({ command: 'validityArtifact' });
}

function validityPostingArtifact() {
  return execute({ command: 'validityPostingArtifact' });
}

function acknowledgeValidity(requestId, candidateId, transactionHash) {
  return execute({ command: 'acknowledgeValidity', requestId, candidateId, transactionHash });
}

function validityFinalizeArtifact() {
  return execute({ command: 'validityFinalizeArtifact' });
}

// ---- live balance (the durable base-state authority) ----

function liveStatus(channelId) {
  return execute({ command: 'liveStatus', channelId });
}

function liveInit(channelId) {
  return execute({ command: 'liveInit', channelId });
}

function livePrepareDepositRecipient(channelId) {
  return execute({ command: 'livePrepareDepositRecipient', channelId });
}

function liveReceiveConfiguredDeposit(channelId, producerReceipt, deposit) {
  return execute({ command: 'liveReceiveConfiguredDeposit', channelId, producerReceipt, deposit });
}

// Put the live balance on the base account `setup-backing` already created, named by the salt it
// recorded in channel_backing.json. `liveInit` would mint a SECOND account for the same channel,
// whose settle chain can never match the signed snapshot's.
function liveInitWithAccountSalt(channelId, accountSalt) {
  return execute({ command: 'liveInitWithAccountSalt', channelId, accountSalt });
}

// Adopt a deposit made to that account's recipient, using the salt it recorded in
// channel_backing.json. The daemon re-derives the recipient from that salt and rejects any salt
// that does not reproduce the deposit's on-chain recipient, so this cannot mis-credit.
function liveReceiveBackingDeposit(channelId, producerReceipt, deposit, depositSalt) {
  return execute({
    command: 'liveReceiveBackingDeposit', channelId, producerReceipt, deposit, depositSalt,
  });
}

function liveBindSnapshot(channelId, signedSnapshot) {
  return execute({ command: 'liveBindSnapshot', channelId, signedSnapshot });
}

function liveSettleInterChannel(channelId, producerReceipt, signedState, debitPayload, descriptor) {
  return execute({
    command: 'liveSettleInterChannel',
    channelId, producerReceipt, signedState, debitPayload, descriptor,
  });
}

function liveSendArtifact(channelId, producerRequestId) {
  return execute({ command: 'liveSendArtifact', channelId, producerRequestId });
}

function liveBackingArtifact(channelId) {
  return execute({ command: 'liveBackingArtifact', channelId });
}

// Prove the pre-sign exit kit of a proposed asset/composition-moving successor (see lib/exit-kit.js).
function livePrepareExitKit(channelId, proposal) {
  return execute({ command: 'livePrepareExitKit', channelId, proposal });
}

function liveAbandonPreparedExitKit(channelId, requestId) {
  return execute({ command: 'liveAbandonPreparedExitKit', channelId, requestId });
}

function liveBaseHead(channelId) {
  return execute({ command: 'liveBaseHead', channelId });
}

function livePrepareCloseFunding(channelId, chainId, rollup, manager) {
  return execute({
    command: 'livePrepareCloseFunding', channelId, chainId, rollup, manager,
  });
}

function liveSettleCloseFunding(channelId, producerReceipt, signedState, plan) {
  return execute({
    command: 'liveSettleCloseFunding', channelId, producerReceipt, signedState, plan,
  });
}

function liveCloseFundingPayoutArtifacts(channelId, producerRequestId, withdrawalProver) {
  return execute({
    command: 'liveCloseFundingPayoutArtifacts',
    channelId, producerRequestId, withdrawalProver,
  });
}

// Every outgoing co-sign must be bound to the resident daemon's authoritative cursor. The
// setup-time channel_backing.json nonce is intentionally not a fallback: it does not advance and
// can make a channel debit succeed before the base settle rejects the stale nonce.
async function authoritativeBaseNonceEnv(channelId) {
  const live = await liveBaseHead(channelId);
  const nonce = live && live.baseNonce;
  if (!Number.isInteger(nonce) || nonce < 0 || nonce > 0xffffffff) {
    throw new Error(`authoritative live base nonce unavailable for channel ${channelId}`);
  }
  return { INTMAX_LIVE_BASE_NONCE: String(nonce) };
}

function liveBurnPayoutArtifacts(channelId, producerRequestId, descriptor, withdrawalProver) {
  return execute({
    command: 'liveBurnPayoutArtifacts',
    channelId, producerRequestId, descriptor, withdrawalProver,
  });
}

function liveReceiveInterChannel(channelId, body) {
  return execute({ command: 'liveReceiveInterChannel', channelId, ...body });
}

// Post-close late lanes (Immunefi #104912, #104915). CloseFundingMaterializer has NO late cursor:
// every late claim proves one receive step from this daemon's own Balance generation of the
// CLOSED HEAD, never from the state after another claim, so claims are independent and may be
// prepared and sent in any order or concurrently.
//
// The candidate starts: `{ starts: [{ commitment, balanceGeneration, source, namesRetainedDeposit }] }`
// for the Manager's `finalizedSettledTxChain()`. The caller asks the materializer
// `isLateClaimStart(channel, commitment)` for each and uses one that L1 admits.
function liveLateClaimStarts(channelId, finalizedSettledTxChain) {
  return execute({ command: 'liveLateClaimStarts', channelId, finalizedSettledTxChain });
}

// When L1 admits none of them: this daemon's own CloseAssetBacking proof of the closed head, as
// `{ commitment, source, backingPublicInputs, compactProof }`; `compactProof` is the calldata of
// `materializer.attestSignedHeadBacking(manager, compactProof)`. `body`:
// { finalizedSettledTxChain, finalizedTokenFundsDigest, startCommitment?, closedHead? }.
function liveLateClaimStartBacking(channelId, body) {
  return execute({ command: 'liveLateClaimStartBacking', channelId, ...body });
}

// Post-close refund lane of a deposit no signed state imported (claimLateDeposit). Read-only on
// the daemon. `body`: { closeIntentDigest, finalBalanceStateH1, finalizedSettledTxChain,
// startCommitment, request?, depositSalt? }.
function livePrepareLateDeposit(channelId, body) {
  return execute({ command: 'livePrepareLateDeposit', channelId, ...body });
}

// Post-close lane of an inter-channel payment no signed state of the channel imported
// (claimLateIncoming). Read-only on the daemon, from the same start as every other late claim.
// `body`: { closeIntentDigest, finalBalanceStateH1, finalizedSettledTxChain, startCommitment,
// descriptor, sourceArtifact, recipientBinding, registeredMemberSetCommitment? }.
// `recipientBinding` is the payee wallet's artifact (`channel_member late-incoming-binding`). It
// opens the closed head when that head has the payee's slot; otherwise it opens the N-of-N signed
// head the payee joined on and carries that head's proof (Immunefi #105082), and
// `registeredMemberSetCommitment` (rollup.channelMemberSetCommitment, read by the caller) is then
// required: a head signed by any other member set is refused. Answers
// { recipientHead: 'closedHead' | 'signedHead', prepared: { statement, signedHeadMemberSet?,
// compactProof, mleJson, mleConfigJson } }.
function livePrepareLateIncoming(channelId, body) {
  return execute({ command: 'livePrepareLateIncoming', channelId, ...body });
}

/// Terminate the resident daemon (server shutdown / test teardown). In-flight waiters are
/// rejected by the child's exit handler; a later command restarts the daemon, which recovers
/// from its durable journal + live snapshots.
function stop() {
  if (!child) return;
  const target = child;
  child = null;
  target.kill();
}

module.exports = {
  JOURNAL, LIVE_ROOT,
  configureLocalValidity, enableLocalValidity,
  execute,
  postDeposit,
  postDepositBatch,
  refuseBlockOfExitedChannel,
  postInterChannel,
  prepareCloseFunding,
  postCloseFunding,
  register,
  stableRequestId,
  canonicalJson,
  status,
  syncOffchainHeads,
  adoptDelegateJoin,
  validityStatus,
  proveValidity,
  validityArtifact,
  validityPostingArtifact,
  acknowledgeValidity,
  validityFinalizeArtifact,
  liveStatus,
  liveInit,
  livePrepareDepositRecipient,
  liveReceiveConfiguredDeposit,
  liveReceiveBackingDeposit,
  liveInitWithAccountSalt,
  liveBindSnapshot,
  liveSettleInterChannel,
  liveSendArtifact,
  liveBackingArtifact,
  livePrepareExitKit,
  liveAbandonPreparedExitKit,
  liveBaseHead,
  livePrepareCloseFunding,
  liveSettleCloseFunding,
  liveCloseFundingPayoutArtifacts,
  authoritativeBaseNonceEnv,
  liveReceiveInterChannel,
  liveLateClaimStarts,
  liveLateClaimStartBacking,
  livePrepareLateDeposit,
  livePrepareLateIncoming,
  liveBurnPayoutArtifacts,
  liveSnapshotExists,
  liveSnapshotPath,
  stop,
};
