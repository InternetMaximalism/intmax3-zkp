const { execFileSync, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

const REPO = path.resolve(__dirname, '..', '..');
const WORK = process.env.INTMAX_WORK_DIR || path.join(REPO, 'wallet-live-work');
const CLI = process.env.CHANNEL_MEMBER_BIN || path.join(REPO, 'target', 'release', 'channel_member');
const RPC = process.env.RPC || 'http://127.0.0.1:8545';
const CHANNELS = (process.env.INTMAX_CHANNELS || '7,8').split(',').map(Number);

// The public Foundry/anvil dev key. Used only after the RPC reports chain id 31337; it is famous
// and worthless — never sign a real-network tx with it.
const ANVIL_DEV_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';

// Select the Foundry wallet without ever putting a real-network private key in argv. The legacy
// raw-key variable remains available only on chain 31337 for Anvil E2Es. Every other chain requires
// a named encrypted Foundry keystore. Foundry reads its password from its standard ETH_PASSWORD /
// password-file mechanism; this service never forwards password material as an argument.
function l1SignerArgsForChain(id, env = process.env) {
  const legacyKey = String(env.INTMAX_DEPOSIT_KEY || '').trim();
  const account = String(env.INTMAX_L1_ACCOUNT || '').trim();

  if (id === DEVNET_CHAIN_ID) {
    if (account) {
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(account)) {
        throw new Error('INTMAX_L1_ACCOUNT must be a Foundry keystore filename (1..128 alphanumeric/._- characters)');
      }
      return ['--account', account];
    }
    return ['--private-key', legacyKey || ANVIL_DEV_KEY];
  }

  if (legacyKey) {
    throw new Error(
      `INTMAX_DEPOSIT_KEY is forbidden on non-dev chain id ${id}: --private-key exposes the secret ` +
      'in process argv. Import it with `cast wallet import <name> --interactive`, unset ' +
      'INTMAX_DEPOSIT_KEY, and set INTMAX_L1_ACCOUNT=<name>.'
    );
  }
  if (!account) {
    throw new Error(
      `INTMAX_L1_ACCOUNT is required on non-dev chain id ${id}; refusing to put a real private ` +
      'key in process argv. Configure a Foundry keystore plus ETH_PASSWORD/password-file.'
    );
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(account)) {
    throw new Error('INTMAX_L1_ACCOUNT must be a Foundry keystore filename (1..128 alphanumeric/._- characters)');
  }
  return ['--account', account];
}

function l1SignerArgs() {
  return l1SignerArgsForChain(chainId());
}

function l1SignerAddress() {
  return sh('cast', ['wallet', 'address', ...l1SignerArgs()], { stdio: 'pipe' }).trim();
}

function chDir(ch) {
  return path.join(WORK, 'ch' + ch);
}

function wc(ch, name) {
  return path.join(chDir(ch), name);
}

function validChannel(ch) {
  const n = parseInt(ch, 10);
  return CHANNELS.includes(n) ? n : null;
}

// `channel_member` prints large JSON artifacts (signed import states, exit-kit envelopes) to stdout,
// and those grow with the channel's slot × token count: every co-signer's Falcon signature is ~76 KB,
// so a channel with several members/delegates and >1 token easily exceeds Node's DEFAULT 1 MB stdout
// cap and dies `spawnSync ... ENOBUFS` mid-import — a failure that looked like an opaque deposit
// error the first time a channel grew past a couple of joined delegates. Give the child a generous
// 512 MB so realistic channel sizes are never truncated.
const CLI_MAX_BUFFER = 512 * 1024 * 1024;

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
      timeout: Number(process.env.INTMAX_CLI_TIMEOUT_MS || 1_200_000),
      maxBuffer: CLI_MAX_BUFFER,
      env: { ...process.env, INTMAX_CHANNEL: String(ch), ...(extraEnv || {}) },
    });
  } catch (e) { throw sanitizeCliError(e); }
}

function sh(bin, args, opts) {
  return execFileSync(bin, args, { encoding: 'utf8', maxBuffer: CLI_MAX_BUFFER, ...opts });
}

// The asynchronous form of `sh`, for L1 work that waits on public-chain finality (minutes to an
// hour): `execFileSync` would stall every other request of the relay for that long. Resolves with
// stdout; rejects with an Error carrying `stdout`, `stderr` and `status` as `execFileSync` does.
function shAsync(bin, args, { cwd, env, timeout = 0 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { cwd, env: env || process.env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '', timer = null;
    child.stdout.setEncoding('utf8').on('data', (chunk) => { stdout += chunk; });
    child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk; });
    if (timeout > 0) timer = setTimeout(() => child.kill('SIGTERM'), timeout);
    child.on('error', (error) => { if (timer) clearTimeout(timer); reject(error); });
    child.on('close', (status, signal) => {
      if (timer) clearTimeout(timer);
      if (status === 0) return resolve(stdout);
      const why = signal ? `killed by ${signal}` : `exit status ${status}`;
      reject(Object.assign(new Error(`${path.basename(bin)} ${args.join(' ')}: ${why}\n${stderr}`),
        { stdout, stderr, status, signal }));
    });
  });
}

// `cli` without blocking the relay; `timeout` 0 waits as long as the command runs (its own L1
// waits are bounded).
async function cliAsync(ch, args, extraEnv, { timeout = 0 } = {}) {
  console.log(`  $ INTMAX_CHANNEL=${ch} channel_member ${args.join(' ')}  (async)`);
  try {
    return await shAsync(CLI, args, { cwd: chDir(ch), timeout,
      env: { ...process.env, INTMAX_CHANNEL: String(ch), ...(extraEnv || {}) } });
  } catch (e) { throw sanitizeCliError(e); }
}

function rollupOf(ch) {
  const b = JSON.parse(fs.readFileSync(wc(ch, 'channel_backing.json'), 'utf8'));
  if (!b.rollup) throw new Error('channel has no rollup in channel_backing.json');
  return b.rollup;
}

// ─── Settlement stack: which chain are we on, and can this deployment produce one? ───────────
//
// The local deployer installs pinned real MLE verifiers on the existing Anvil rollup. It is
// still a devnet-only orchestration path. Public networks require an operator-owned deployment
// prepared before funding; HTTP requests cannot silently replace that rollup.
const DEVNET_CHAIN_ID = 31337;

let _chainId; // cached: a fixed RPC cannot change chain id mid-process.
function chainId() {
  if (_chainId === undefined) {
    const raw = execFileSync('cast', ['chain-id', '--rpc-url', RPC], { encoding: 'utf8' }).trim();
    const n = Number(raw);
    if (!Number.isInteger(n) || n <= 0) {
      // Fail closed: an unreadable chain id must never be resolved as "probably devnet".
      throw new Error(`cannot read the chain id from ${RPC} (got ${JSON.stringify(raw)})`);
    }
    // The operator's configured chain (L1_CHAIN_ID, the block producer's setting) outranks the
    // RPC's word: one answer of 31337 from a wrong, misrouted or intercepted RPC would otherwise
    // turn on every devnet-only route and signer shortcut for the life of the process.
    const pinned = process.env.L1_CHAIN_ID;
    if (pinned && Number(pinned) !== n) {
      throw new Error(`the RPC ${RPC} answers chain ${n} but L1_CHAIN_ID is ${pinned}: refusing to use it`);
    }
    _chainId = n;
  }
  return _chainId;
}

/// A refusal the routes report verbatim, with an HTTP status that says "your deployment is not
/// provisioned for this", not "something broke".
class SettlementUnavailable extends Error {
  constructor(payload, status) {
    super(payload.error);
    this.name = 'SettlementUnavailable';
    this.httpStatus = status || 409;
    this.payload = payload;
  }
}

/// Return this channel's settlement stack, deploying it ONLY where deploying it is correct.
///
/// anvil (31337): unchanged — deploy on demand, exactly as the wallet demo has always done.
///
/// Any real chain: NO deploy on demand. `DeployCloseCli.s.sol` — the only script that installs
/// real MLE/WHIR verifier data for the four settlement statements — deploys its OWN IntmaxRollup,
/// so it can only be run BEFORE the channel is funded. By the time an API route needs a settlement
/// stack the channel is already backed (the runbook ships `channel_backing.json` in), so deploying
/// now would put the registration, the manager and the exit path on a NEW rollup while the money
/// stayed on the old one. The CLI refuses that; this returns the same refusal as structured JSON
/// so a client sees an actionable operator task rather than a 500.
function ensureSettlement(ch) {
  const p = wc(ch, 'settlement.json');
  if (fs.existsSync(p)) return readJson(p);
  if (chainId() === DEVNET_CHAIN_ID) {
    // The rollup has one immutable exit materializer shared by every channel manager.
    const rollup = rollupOf(ch).toLowerCase();
    const sibling = CHANNELS.filter(other => other !== ch)
      .map(other => wc(other, 'settlement.json')).filter(file => fs.existsSync(file))
      .map(readJson).find(binding => String(binding.rollup).toLowerCase() === rollup);
    cli(ch, ['deploy-settlement', RPC], {
      WALLET_EXISTING_SETTLEMENT_MANAGER: sibling ? sibling.manager : '0x0000000000000000000000000000000000000000',
    });
    return readJson(p);
  }
  let backedRollup = '';
  try {
    backedRollup = readJson(wc(ch, 'channel_backing.json')).rollup || '';
  } catch (e) { /* unbacked channel: the ordering advice below is exactly what it needs */ }
  throw new SettlementUnavailable({
    error: 'no settlement stack for this channel, and one cannot be deployed now',
    chainId: chainId(),
    backingRollup: backedRollup,
    detail:
      'On a real chain the settlement stack must be deployed BEFORE the channel is funded: the ' +
      'only script with pinned settlement VKs, DeployCloseCli.s.sol, deploys its own ' +
      'IntmaxRollup. Deploying it now would register the channel and its ChannelSettlementManager ' +
      'on a new rollup while the deposit stayed on ' + (backedRollup || 'the existing rollup') + '.',
    operatorAction:
      'In a fresh per-channel work dir, before setup-backing: ' +
      'INTMAX_CHANNEL=<ch> INTMAX_L1_ACCOUNT=<keystore name> ' +
      'ETH_PASSWORD=</root-only/password-file> FRAUD_TREASURY=<addr> ' +
      'INTMAX_COSIGNER_KEYFILE=<0600 file> channel_member deploy-settlement <rpc>, then ' +
      'setup-backing <rpc> <the rollup it prints>, then init. See doc/docs/deploy-runbook.md.',
    missingCapability:
      'Attaching a real settlement stack to an ALREADY-DEPLOYED rollup (registerChannel + ' +
      'ChannelSettlementVerifier with the four real VKs + ChannelSettlementManager + ' +
      'registerSettlementManager, against an existing rollup address) has no forge script yet.',
  });
}

// Reconcile a convenience settlement record with the crash-safe ACTIVE binding owned by the
// channel CLI. The command is keyless, but it also revalidates the production activation
// checkpoint and the current participant root/count before returning.
function verifyActiveSettlementBinding(ch, settlement) {
  const materializer = settlement
    && (settlement.close_funding_materializer || settlement.closeFundingMaterializer);
  if (!settlement || !settlement.manager || !settlement.rollup || !settlement.verifier
      || !materializer) {
    throw new Error('settlement.json is missing manager, rollup, verifier, or close-funding materializer');
  }
  const raw = cli(ch, [
    'verify-settlement-binding',
    String(settlement.manager),
    RPC,
    String(settlement.rollup),
    String(settlement.verifier),
  ]);
  let binding;
  try {
    binding = JSON.parse(raw);
  } catch (error) {
    throw new Error(`verify-settlement-binding returned invalid JSON: ${error.message}`);
  }
  if (!binding || binding.schemaVersion !== 1 || binding.status !== 'active') {
    throw new Error('verify-settlement-binding did not return an ACTIVE v1 authority');
  }
  if (String(binding.closeFundingMaterializer || '').toLowerCase()
      !== String(materializer).toLowerCase()) {
    throw new Error('settlement.json close-funding materializer differs from durable ACTIVE binding');
  }
  return binding;
}

/// Route error handler: reports a `SettlementUnavailable` (or any error carrying a payload) as the
/// structured refusal it is, and everything else as it did before. INTENTIONALLY SIMPLE — one
/// helper so no route can forget to distinguish "not provisioned" from "broke".
function failRoute(res, e) {
  console.error(e.stderr ? String(e.stderr) : (e.message || e));
  if (e && e.payload) return res.status(e.httpStatus || 409).json(e.payload);
  return res.status(500).json({ error: String((e && e.stderr) || (e && e.message) || e) });
}

function readJson(filepath) {
  return JSON.parse(fs.readFileSync(filepath, 'utf8'));
}

function writeJson(filepath, data) {
  // Workflow artifacts are crash-recovery records, not disposable request scratch. A process death
  // during truncate/write must not turn them into malformed JSON and strand an already-signed
  // channel transition. Keep the temporary file beside the destination so rename is atomic.
  fs.mkdirSync(path.dirname(filepath), { recursive: true });
  const tmp = `${filepath}.tmp-${process.pid}-${Date.now()}-${writeJson.sequence++}`;
  let fd;
  try {
    fd = fs.openSync(tmp, 'wx', 0o600);
    fs.writeFileSync(fd, JSON.stringify(data, null, 2));
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmp, filepath);
    // Persist the directory entry as well as the file contents. Some filesystems/platforms reject
    // fsync on a directory; the atomic rename still prevents malformed JSON in that case.
    try {
      const dirFd = fs.openSync(path.dirname(filepath), 'r');
      try { fs.fsyncSync(dirFd); } finally { fs.closeSync(dirFd); }
    } catch (e) {
      if (!e || !['EINVAL', 'ENOTSUP', 'EISDIR'].includes(e.code)) throw e;
    }
  } catch (e) {
    if (fd !== undefined) fs.closeSync(fd);
    try { fs.rmSync(tmp, { force: true }); } catch (_) { /* preserve the original error */ }
    throw e;
  }
}
writeJson.sequence = 0;

module.exports = {
  REPO, WORK, CLI, RPC, CHANNELS, DEVNET_CHAIN_ID, l1SignerArgsForChain, l1SignerArgs,
  l1SignerAddress, chDir, wc, validChannel, cli, sh, cliAsync, shAsync,
  rollupOf, readJson, writeJson, chainId, ensureSettlement, failRoute, SettlementUnavailable,
  verifyActiveSettlementBinding,
};
