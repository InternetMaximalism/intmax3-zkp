'use strict';
// L1 deposit sequencer for a relay on a PUBLIC chain.
//
// WHY. The block producer consumes the rollup's L1 deposits strictly in deposit-index order
// ("L1 deposit index k is stale or skipped; producer expects j"), for every channel on the rollup
// at once, and a channel's live balance accepts a producer receipt only if it is newer than the
// last transition it applied. Leaving each import to the depositor's own browser therefore broke
// a multi-user deployment twice over: one deposit whose browser went away blocked every later
// import on the rollup, and a deposit journaled but not received by its channel before that
// channel moved on could never be credited at all. Both were reproduced on the public-chain
// rehearsal before this module existed.
//
// WHAT. Deposits are consumed here, in index order, as soon as they are reorg-safe, regardless of
// who is online. A run of consecutive deposits is journaled as ONE producer block (see "dust"
// below), whatever their recipients; then
//   * a deposit to one of this relay's channels is imported into that channel, crediting
//     the slot whose bound (B-1b) exit address is the depositor — the same rule as the CLI's
//     `auto` slot. A depositor bound to no slot cannot be credited to anyone's slot; its deposit is
//     held in the channel's OPERATOR delegate slot (the delegate bootstrap-real-chain.js creates
//     with the genesis) so the funds stay recoverable, and the outcome records it for a refund.
//   * a deposit to any other recipient is only recorded as journaled.
// The browser's import request just runs the sequencer through its own deposit and reports the
// recorded outcome. Every economic value still comes from the CLI's on-chain verification.
const fs = require('fs');
const path = require('path');
const cli = require('./cli');
const producer = require('./block-producer');
const { importL1Deposit } = require('./deposit-pipeline');

const DEPOSITED_TOPIC0 = '0x35cffad0c6ce159deaf160c503b69a374a9751e480083db7e6849e00f1a2c4fe';
// The CLI's reorg-safety depth (`min_confirmations_for` in channel_member): 3 on Sepolia, 12 on
// every other public chain. The CLI enforces it again on import; this only decides when to try.
const minConfirmations = () => (Number(cli.chainId()) === 11155111 ? 3 : 12);
const LOG_WINDOW = Number(process.env.L1_LOG_WINDOW_BLOCKS || 50000);
const RANGE_REFUSAL = /block range|range.*(exceed|too (large|wide|big))|exceed.*range|too many (blocks|results)|more than \d+ results|response size|limit exceeded/i;

const STATE_FILE = () => path.join(cli.WORK, 'producer', 'deposit-sequencer.json');

function rpc(method, params) {
  return JSON.parse(cli.sh('cast', ['rpc', method, ...params.map(p => (typeof p === 'string' ? p : JSON.stringify(p))), '--rpc-url', cli.RPC], { stdio: 'pipe' }));
}
const hex = n => '0x' + n.toString(16);
const num = value => Number(BigInt(value));

function readState() {
  try { return JSON.parse(fs.readFileSync(STATE_FILE(), 'utf8')); }
  catch (error) { if (error.code !== 'ENOENT') throw error; return null; }
}
function writeState(state) {
  fs.mkdirSync(path.dirname(STATE_FILE()), { recursive: true, mode: 0o700 });
  const temp = STATE_FILE() + '.tmp';
  fs.writeFileSync(temp, JSON.stringify(state), { mode: 0o600 });
  fs.renameSync(temp, STATE_FILE());
}

// Where the log scan starts: no Deposited log can be older than the rollup's deployment. Public
// RPCs prune historical state (publicnode keeps a few thousand blocks), so it cannot be found by
// probing old code once the rollup is a few days old; it is read, in order, from the operator's
// explicit DEPOSIT_SCAN_FROM_BLOCK, from the forge broadcast that deployed this rollup
// (CONTRACTS_DIR/broadcast/Deploy.s.sol/<chain>/run-*.json), and only then probed (archive RPCs,
// the local devnet). An earlier block is harmless; a later one would stall the sequence.
function scanStart(rollup, head) {
  const configured = process.env.DEPOSIT_SCAN_FROM_BLOCK;
  if (configured !== undefined && configured !== '') {
    const block = Number(configured);
    if (!Number.isSafeInteger(block) || block < 0) throw new Error('DEPOSIT_SCAN_FROM_BLOCK must be a block number');
    return block;
  }
  const recorded = deploymentBlockFromBroadcast(rollup);
  if (recorded !== null) return recorded;
  try {
    return deploymentBlock(rollup, head);
  } catch (error) {
    throw new Error(`cannot find the block rollup ${rollup} was deployed at (${String((error && (error.stderr || error.message)) || error).trim()}); `
      + 'set DEPOSIT_SCAN_FROM_BLOCK to it (or to any earlier block)');
  }
}

function deploymentBlockFromBroadcast(rollup) {
  const dir = process.env.CONTRACTS_DIR;
  if (!dir) return null;
  const runs = path.join(dir, 'broadcast', 'Deploy.s.sol', String(cli.chainId()));
  let files;
  try { files = fs.readdirSync(runs).filter(f => /^run-.*\.json$/.test(f)); } catch (_) { return null; }
  for (const file of files) {
    let run;
    try { run = JSON.parse(fs.readFileSync(path.join(runs, file), 'utf8')); } catch (_) { continue; }
    const create = (run.transactions || []).find(t => t.transactionType === 'CREATE' && t.contractName === 'IntmaxRollup'
      && String(t.contractAddress).toLowerCase() === rollup);
    const receipt = create && (run.receipts || []).find(r => r.transactionHash === create.hash);
    if (receipt && receipt.blockNumber !== undefined) return num(receipt.blockNumber);
  }
  return null;
}

// The first block holding the rollup's code (needs historical state: archive RPCs, the devnet).
function deploymentBlock(rollup, head) {
  let low = 0, high = head;
  while (low < high) {
    const mid = Math.floor((low + high) / 2);
    if (rpc('eth_getCode', [rollup, hex(mid)]) === '0x') low = mid + 1; else high = mid;
  }
  return low;
}

function channelsByRecipient() {
  const map = new Map();
  for (const ch of cli.CHANNELS) {
    const file = cli.wc(ch, 'channel_backing.json');
    if (!fs.existsSync(file)) continue;
    const backing = cli.readJson(file);
    if (backing.deposit_recipient) map.set(String(backing.deposit_recipient).toLowerCase(), ch);
  }
  return map;
}

function rollupAddress() {
  const rollups = new Set(cli.CHANNELS.filter(ch => fs.existsSync(cli.wc(ch, 'channel_backing.json')))
    .map(ch => String(cli.rollupOf(ch)).toLowerCase()));
  if (rollups.size !== 1) throw new Error(`the relay's channels must share one rollup (found ${rollups.size})`);
  return [...rollups][0];
}

// Record every reorg-safe Deposited log from the cursor on, paging within the RPC's range cap.
function scan(state, head) {
  const safeHead = head - (minConfirmations() - 1);
  let window = LOG_WINDOW;
  while (state.scanFrom <= safeHead) {
    const to = Math.min(safeHead, state.scanFrom + window - 1);
    let logs;
    try {
      logs = rpc('eth_getLogs', [{ address: state.rollup, fromBlock: hex(state.scanFrom), toBlock: hex(to), topics: [DEPOSITED_TOPIC0] }]);
    } catch (error) {
      const text = String((error && (error.stderr || error.message)) || error);
      if (window === 1 || !RANGE_REFUSAL.test(text)) throw error;
      window = Math.max(1, Math.floor(window / 2));
      continue;
    }
    for (const log of logs) {
      if (log.removed) throw new Error('RPC returned a removed Deposited log inside the reorg-safe range');
      const body = String(log.data).replace(/^0x/, '');
      const index = num(log.topics[1]);
      state.pending[index] = {
        index,
        txHash: log.transactionHash,
        blockNumber: num(log.blockNumber),
        depositor: '0x' + body.slice(24, 64).toLowerCase(),
        recipient: '0x' + body.slice(64, 128).toLowerCase(),
      };
    }
    state.scanFrom = to + 1;
  }
}

// Slots whose bound exit address is the depositor, among the ACTIVE participants.
function boundSlots(snapshot, depositor) {
  const balance = snapshot.state.balanceState;
  const active = Number(balance.memberCount) + Number(balance.delegateCount);
  const recipients = balance.recipients || [];
  const slots = [];
  for (let slot = 0; slot < active; slot++) {
    if (String(recipients[slot] || '').toLowerCase() === depositor) slots.push(slot);
  }
  return slots;
}

// ── "dust": hunt-2 (T1-1 variant B, E6-2) and hunt-4 (K4-05) ────────────────────────────────
// `IntmaxRollup.deposit` is permissionless and accepts 1 wei, to any recipient, a channel's public
// deposit recipient included. Journaling each deposit as its own producer block put one L1 posting
// round per deposit in front of the next channel sub-block (hunt-2), and made every dust deposit
// to a relay channel one more unfinalized block for the admission gates that count them
// (`interSendBacklogRefusal`, `assertQueueDrains`), which then refused other users' sends and
// burns (hunt-4). So deposits are journaled as RUNS: one keyless block for up to DEPOSIT_BATCH_MAX
// consecutive deposits, whoever their recipients are. A deposit to a relay channel is credited
// AFTER its run is journaled, by the ordinary import, which asks the producer for the receipt of
// the block that sealed the leaf (`postDeposit` of a sealed leaf returns it; the live balance
// applies each leaf of that block once). Every deposit must end up journaled, credited or not, or
// every later deposit on the rollup stalls.
//
// A run opens a block only while fewer than DEPOSIT_MAX_UNFINALIZED_BLOCKS (default 4) deposit
// blocks journaled here are not finalized on L1 yet, so K dust deposits add at most that many
// unfinalized blocks whatever K is and whoever they are addressed to. A run with NO deposit to a
// relay channel is deferred further: it opens a block only when
//   (a) a deposit to one of this relay's channels is waiting behind it (index order forces it), or
//   (b) the producer has no block that is not yet finalized on L1 (the run is then the only block
//       of the next validity candidate), or
//   (c) its oldest deposit has waited DEPOSIT_JOURNAL_MAX_DEFER_MS (default 1 h).
// A daemon that runs no resident validity prover (the devnet) has nothing to bound against: every
// run opens its block at once.
// What dust still costs: the validity prover spends one recursive step per deposit leaf (inside
// one block); every dust deposit to a relay channel is still one custody import (an exit-kit proof
// and an N-of-N head, no block); and a deposit behind K dust deposits waits for ceil(K / max)
// blocks, each of which may wait for an older deposit block to be finalized, and for the imports
// of the relay-channel deposits in front of it.
const DEPOSIT_BATCH_MAX = Math.max(1, Math.min(128, Number(process.env.DEPOSIT_BATCH_MAX || 128)));
const DEPOSIT_JOURNAL_MAX_DEFER_MS = Number(process.env.DEPOSIT_JOURNAL_MAX_DEFER_MS || 3600_000);
const DEPOSIT_MAX_UNFINALIZED_BLOCKS = Math.max(1, Math.floor(Number(process.env.DEPOSIT_MAX_UNFINALIZED_BLOCKS) || 4));

// The consecutive pending deposits from `index` on, up to one block's worth.
function depositRun(state, index) {
  const run = [];
  for (let i = index; run.length < DEPOSIT_BATCH_MAX && state.pending[i]; i++) run.push(state.pending[i]);
  return run;
}

// How many deposit blocks this sequencer journaled are not finalized on L1 (`state.depositBlocks`
// holds their producer block numbers). 0 without a resident validity prover; `null` when the
// daemon's L1 read-back failed, which is decided again at the next pass.
async function unfinalizedDepositBlocks(state) {
  let validity;
  try { validity = await producer.validityStatus(); }
  catch (error) {
    if (!error || error.code !== 'validity_not_configured') return null;
    state.depositBlocks = [];
    return 0;
  }
  const finalized = Number(validity.finalizedBlockNumber);
  if (!Number.isSafeInteger(finalized)) return null;
  state.depositBlocks = (state.depositBlocks || []).filter(block => block > finalized);
  return state.depositBlocks.length;
}

// Whether a run with no deposit to a relay channel may open a block now: (a), (b), (c) above.
async function strangersMayOpenABlock(state, recipients, run) {
  const last = run[run.length - 1].index;
  // (a) a deposit of one of this relay's channels is queued behind the run.
  if (Object.values(state.pending).some(entry => entry.index > last && recipients.has(entry.recipient))) return true;
  const oldest = run[0];
  if (!oldest.deferredSince) oldest.deferredSince = Date.now();
  if (Date.now() - oldest.deferredSince >= DEPOSIT_JOURNAL_MAX_DEFER_MS) return true;   // (c)
  let validity;
  try { validity = await producer.validityStatus(); }
  catch (error) {
    if (error && error.code === 'validity_not_configured') return true;
    return false; // a transient L1 read-back failure of the daemon: decide at the next pass
  }
  if (validity.candidate) return false;
  return Number(validity.finalizedBlockNumber) === Number((await producer.status()).blockNumber); // (b)
}

// Journal a run of deposits as ONE producer block, without crediting any channel. Returns the
// producer's receipt of that block.
async function journalRun(run, withLock) {
  const ch = cli.CHANNELS.find(c => fs.existsSync(cli.wc(c, 'channel_backing.json')));
  return withLock(ch, async () => {
    const requests = [];
    for (const entry of run) {
      // The CLI verifies each deposit on chain synchronously: yield between them so a full run
      // does not stall the relay's other requests.
      await new Promise(resolve => setImmediate(resolve));
      cli.cli(ch, ['inspect-l1-deposit', entry.txHash, cli.RPC, 'sequencer_deposit.json', '--journal-only', String(entry.index)]);
      requests.push(cli.readJson(cli.wc(ch, 'sequencer_deposit.json')));
    }
    return requests.length === 1 ? producer.postDeposit(requests[0]) : producer.postDepositBatch(requests);
  });
}

// The bound above stops deposit blocks until L1 finalizes older ones, and nothing else may be
// asking for that publication (a block of strangers' deposits has no import that would): ask.
function publishDepositBlocks() {
  const ch = cli.CHANNELS.find(c => fs.existsSync(cli.wc(c, 'channel_backing.json')));
  require('./wallet-l1').publishLater(ch, 'deposit blocks that are not finalized yet');
}

async function consumed(index) {
  return Number((await producer.status()).nextDepositIndex) > index;
}

// Refusals by the CLI's inspection of the deposit itself: retrying cannot change them. So is a
// refusal of the import by the channel's co-signers before the channel received anything (the
// pipeline's proposal run: `error.depositImportRefused`). Everything else (RPC, confirmations seen
// through a lagging node, a busy daemon) is retried, so a transient failure never leaves a user's
// deposit journaled without its credit.
const DETERMINISTIC_REFUSAL = /refusing to guess which one to import|exceeds u64|exceeds u32/;

// Credit a deposit, already journaled, to one of this relay's channels. Returns the outcome, or
// throws to retry.
async function credit(ch, entry, withLock) {
  return withLock(ch, async () => {
    const snapshot = cli.readJson(cli.wc(ch, 'channel_snapshot.json'));
    const slots = boundSlots(snapshot, entry.depositor);
    if (slots.length > 1) {
      // A duplicated exit address makes the owner ambiguous; the CLI refuses it too.
      return { index: entry.index, channel: ch, error: `depositor ${entry.depositor} is the exit address of several slots (${slots.join(',')})` };
    }
    let slot = slots[0], custody = false;
    if (slots.length === 0) {
      const balance = snapshot.state.balanceState;
      if (Number(balance.delegateCount) < 1) {
        return { index: entry.index, channel: ch, error: `depositor ${entry.depositor} is bound to no slot and the channel has no operator delegate` };
      }
      slot = Number(balance.memberCount);
      custody = true;
      console.error(`[deposit-sequencer] deposit #${entry.index} ${entry.txHash} to channel ${ch} is from `
        + `${entry.depositor}, bound to no slot: held in the operator delegate slot ${slot} for a refund`);
    }
    try {
      await importL1Deposit(ch, slot, entry.txHash, { allowUnboundDepositor: custody });
      return { index: entry.index, channel: ch, slot, custody };
    } catch (error) {
      const text = String((error && (error.stderr || error.message || error.stdout)) || error);
      // If the channel already received it, the import must be finished, never abandoned: its
      // live balance is ahead of the signed head until then.
      if ((await producer.liveStatus(ch)).awaitingChannelBinding) throw error;
      if (!(error && error.depositImportRefused) && !DETERMINISTIC_REFUSAL.test(text)) throw error;
      return { index: entry.index, channel: ch, error: text.slice(0, 2000) };
    }
  });
}

let running = Promise.resolve();

// Consume every reorg-safe deposit the producer is waiting for, in order. Serialized.
function run(withLock) {
  const pass = running.then(async () => {
    let state = readState();
    const rollup = rollupAddress();
    const head = num(rpc('eth_blockNumber', []));
    if (!state || state.rollup !== rollup) {
      state = { rollup, scanFrom: scanStart(rollup, head), pending: {}, outcomes: {} };
    }
    scan(state, head);
    writeState(state);
    const recipients = channelsByRecipient();
    const journaledNow = new Set();
    for (;;) {
      const next = Number((await producer.status()).nextDepositIndex);
      // The oldest pending deposit: the producer's next one, or an earlier one the producer already
      // consumed whose credit did not finish — it is retried, never dropped. Dropping
      // consumed-but-uncredited entries here left a received deposit with no owner on 2026-11-11
      // (rehearsal: deposit #2 vanished from both `pending` and `outcomes` after its import was
      // refused for the head's unfinalized backing).
      const index = Object.keys(state.pending).map(Number).sort((a, b) => a - b).find(i => i <= next);
      if (index === undefined) break;
      const entry = state.pending[index];
      if (index === next) {
        // Journal the run that starts here as one block. Nothing is credited yet: the deposits of
        // this relay's channels stay in `pending`, now below the producer's cursor, and are
        // credited by the passes of this loop that follow — the same path as after a crash.
        const batch = depositRun(state, index);
        const unfinalized = await unfinalizedDepositBlocks(state);
        let open = unfinalized !== null && unfinalized < DEPOSIT_MAX_UNFINALIZED_BLOCKS;
        if (unfinalized !== null && !open) publishDepositBlocks();
        if (open && !batch.some(queued => recipients.has(queued.recipient))) {
          open = await strangersMayOpenABlock(state, recipients, batch);
        }
        if (!open) {
          writeState(state); // keeps `deferredSince` and the pruned `depositBlocks`
          break;
        }
        const receipt = await journalRun(batch, withLock);
        const last = batch[batch.length - 1].index;
        if (!(await consumed(last))) {
          throw new Error(`deposits #${index}..#${last} were journaled but the producer did not consume them`);
        }
        const block = Number(receipt && receipt.blockNumber);
        if (Number.isSafeInteger(block)) state.depositBlocks = [...(state.depositBlocks || []), block];
        for (const done of batch) {
          if (recipients.has(done.recipient)) { journaledNow.add(done.index); continue; }
          state.outcomes[done.txHash.toLowerCase()] = { index: done.index, journaled: true, at: Date.now() };
          delete state.pending[done.index];
        }
        writeState(state);
        continue;
      }
      // Sealed in a producer block: credit it if it is a deposit of one of this relay's channels.
      const ch = recipients.get(entry.recipient);
      if (ch !== undefined && !journaledNow.has(index)) {
        console.error(`[deposit-sequencer] deposit #${index} ${entry.txHash} was consumed by the producer but not credited yet; retrying its import`);
      }
      const outcome = ch === undefined ? { index, journaled: true } : await credit(ch, entry, withLock);
      if (outcome.error) {
        console.error(`[deposit-sequencer] deposit #${index} ${entry.txHash} is not credited: ${outcome.error}`);
      }
      state.outcomes[entry.txHash.toLowerCase()] = { ...outcome, at: Date.now() };
      delete state.pending[index];
      writeState(state);
    }
    return state;
  });
  running = pass.catch(() => {});
  return pass;
}

// The browser's import: consume the sequence through this deposit, then report what happened
// to it. While it is not yet reorg-safe, answer with the CLI's own confirmation refusal so the
// wallet keeps waiting instead of failing.
async function importThrough(ch, txHash, withLock) {
  const key = String(txHash).toLowerCase();
  const receipt = rpc('eth_getTransactionReceipt', [txHash]);
  if (!receipt) throw new Error(`deposit tx ${txHash} is not mined yet (no blockNumber)`);
  if (receipt.status !== '0x1') throw new Error(`deposit tx ${txHash} did not succeed (status ${receipt.status})`);
  const head = num(rpc('eth_blockNumber', []));
  const confirmations = head - num(receipt.blockNumber) + 1;
  if (confirmations < minConfirmations()) {
    throw new Error(`deposit tx ${txHash} has ${confirmations} confirmation(s), need ${minConfirmations()} on chain ${cli.chainId()} (reorg safety) — refusing`);
  }
  const state = await run(withLock);
  const outcome = state.outcomes[key];
  if (!outcome) {
    const log = (receipt.logs || []).find(l => String(l.address).toLowerCase() === state.rollup
      && String(l.topics && l.topics[0]).toLowerCase() === DEPOSITED_TOPIC0);
    if (!log) throw new Error(`tx ${txHash} is not a deposit to this relay's rollup`);
    const index = num(log.topics[1]);
    if (state.pending[index] || index >= Number((await producer.status()).nextDepositIndex)) {
      throw new Error(`deposit #${index} is queued behind earlier deposits; retry shortly`);
    }
    // Consumed before this relay recorded outcomes (an earlier import path): the channel state
    // is the authority.
    return { channel: ch, legacy: true };
  }
  if (outcome.error) throw new Error(`deposit ${txHash} was not credited: ${outcome.error}`);
  if (outcome.journaled || outcome.channel !== ch) {
    throw new Error(`deposit ${txHash} is not for channel ${ch}`);
  }
  if (outcome.custody) {
    throw new Error(`deposit ${txHash} came from an address that did not join this channel; it is held `
      + `by the channel operator for a refund. Deposit from the wallet you joined with.`);
  }
  return outcome;
}

function start(withLock, periodMs = Number(process.env.DEPOSIT_SEQUENCER_MS || 20000)) {
  const tick = () => run(withLock).catch(error => console.error('[deposit-sequencer]', (error && (error.stderr || error.message)) || error));
  tick();
  return setInterval(tick, periodMs).unref();
}

module.exports = { run, importThrough, start, boundSlots, minConfirmations };
