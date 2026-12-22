'use strict';
// Production-topology acceptance for a PUBLIC-CHAIN wallet relay, run against the rehearsal chain
// (public-chain-rehearsal.sh: anvil with a non-devnet chain id behind the public-RPC limits proxy).
//
// It differs from wallet-tail-e2e.js (the devnet acceptance) in the ways production differs:
//   * channels are bootstrapped by the operator (bootstrap-real-chain.js): genesis with an
//     operator delegate, settlement ACTIVE, L1-registered. Users never create a channel; every
//     user JOINS an existing, bound channel. (On devnet the first user creates the genesis, so a
//     join onto a bound genesis never happened there and its propagation bug shipped.)
//   * several users per channel, joining before AND after the channel's first deposit;
//   * deposits come from ordinary accounts and wait for the chain's own confirmation depth; the
//     relay's devnet-only deposit helper is not used;
//   * the relay is restarted mid-run and the flow continues;
//   * a partial withdrawal is settled on L1 by the relay in the background: the producer history
//     is published and finalized up to the head the payout proof is anchored at, the rollup credits
//     the payout on that proof, and the recipient pulls it with its own account. The burner keeps
//     sending in and out of the channel meanwhile: nothing holds the channel.
// It follows the browser's API sequence (wallet-live.html): init → deposit-info → L1 deposit →
// ticket → import-deposit (retrying only on the confirmation refusal) → cosign / inter/send.
//
// Env: WALLET_E2E_DIR (state, resumable), RPC (the proxy), WALLET_E2E_URL (relay HTTP base),
//      REHEARSAL_RESTART (command that restarts the relay; optional).
const fs = require('fs'), path = require('path'), cp = require('child_process'), crypto = require('crypto');
const { Wallet } = require('../../../node/common/wallet');

const directory = process.env.WALLET_E2E_DIR, rpc = process.env.RPC, base = process.env.WALLET_E2E_URL;
if (!directory || !rpc || !base || ![rpc, base].every(u => ['localhost', '127.0.0.1'].includes(new URL(u).hostname))) {
  throw Error('explicit state directory and loopback RPC/relay required');
}
// anvil's public dev accounts 1..4 (account 0 is the operator; 4 never joins).
const OUTSIDER = '0x15d34aaf54267db7d7c367839aaf71a00a2c6a65';
const USERS = {
  A: { ch: 7, address: '0x70997970c51812dc3a010c7d01b50e0d17dc79c8' },
  B: { ch: 8, address: '0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc' },
  C: { ch: 7, address: '0x90f79bf6eb2c4f870365e785982e1f101e93b906' },
};
const ETH = n => (BigInt(Math.round(n * 1e6)) * 10n ** 12n).toString();
const wallet = new Wallet();
const file = name => path.join(directory, name + '.json');
const read = name => JSON.parse(fs.readFileSync(file(name)));
function save(name, value) { const dest = file(name), temp = dest + '.tmp'; fs.writeFileSync(temp, JSON.stringify(value), { mode: 0o600 }); fs.renameSync(temp, dest); return value; }
async function once(name, fn) { return fs.existsSync(file(name)) ? read(name) : save(name, await fn()); }
// A destination head whose inter-channel credit still waits for its exit kit answers 409
// `kitPending`: wait and retry. No signature waits for L1 finality (the 2026-11-09 wait was removed
// on 2026-11-25), so any other refusal fails the run.
const BACKING_PENDING = /kitPending/;
async function untilBacked(fn, what, limitMs = 40 * 60 * 1000) {
  const t0 = Date.now();
  for (;;) {
    try { return await fn(); }
    catch (e) {
      if (!BACKING_PENDING.test(String(e.message || e)) || Date.now() - t0 > limitMs) throw e;
      log(`${what}: waiting for the credited head's exit kit (${((Date.now() - t0) / 1000).toFixed(0)}s)`);
      await sleep(10000);
    }
  }
}
function cast(...args) { return cp.execFileSync('cast', [...args, '--rpc-url', rpc], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }).trim(); }
const sleep = ms => new Promise(r => setTimeout(r, ms));
function log(...args) { console.log(new Date().toISOString().slice(11, 19), ...args); }

function api(ch, route, body, { raw = false } = {}) {
  return new Promise((resolve, reject) => {
    const bytes = body == null ? null : JSON.stringify(body);
    const url = base + route + (route.includes('?') ? '&' : '?') + 'channel=' + ch;
    const request = require('http').request(url, { agent: false, method: bytes ? 'POST' : 'GET', headers: { 'Content-Type': 'application/json', ...(bytes ? { 'Content-Length': Buffer.byteLength(bytes) } : {}) } }, response => {
      let text = ''; response.on('data', c => { text += c; });
      response.on('end', () => {
        if (response.statusCode >= 400) { const e = Error(`${route} ${response.statusCode}: ${text.slice(-3000)}`); e.status = response.statusCode; e.body = text; return reject(e); }
        try { resolve(raw ? text : JSON.parse(text)); } catch (error) { reject(Error(`${route}: non-JSON ${text.slice(0, 200)}`)); }
      });
    });
    request.setTimeout(3 * 3600 * 1000, () => request.destroy(Error('timeout ' + route)));
    request.on('error', reject); request.end(bytes);
  });
}

// A head is adopted only with the proofs of the changes to this slot the session has not verified
// (credits, and, for a session without a record of the slot, its own last debit): ask the wallet
// which and fetch them from the relay (the page does the same). Every `wallet.keygen(seed)` here
// starts a session with no record, so each user switch is a recovery from the seed alone.
async function creditEvidence(wallet, ch, view) {
  const request = wallet.creditEvidenceRequest(view);
  if (!Array.isArray(request.need) || request.need.length === 0) return undefined;
  const records = [];
  for (const n of request.need) {
    const need = n.query || Number(n.tokenSlot) + ':' + String(n.cell).toLowerCase() + ':' + Number(n.count);
    const text = await api(ch, '/api/credit-evidence?slot=' + Number(request.slot) + '&need=' + need, null, { raw: true });
    const inner = text.trim().replace(/^\[/, '').replace(/\]$/, '').trim();
    if (inner) records.push(inner);
  }
  return '[' + records.join(',') + ']';
}
// A delegate holds only its own slot: it imports the relay's view of its slot, never the snapshot.
const pkGOf = {};
async function load(user) {
  const u = USERS[user];
  pkGOf[user] = wallet.keygen(read('seed-' + user)).pkG;
  const view = await api(u.ch, '/api/view?pkG=' + pkGOf[user], null, { raw: true });
  return wallet.importView(view, await creditEvidence(wallet, u.ch, view));
}

// Wait for the published head to reach `ack.stateVersion`, then return this user's view of it.
async function viewAtLeast(user, ack) {
  const u = USERS[user];
  for (let i = 0; i < 600; i++) {
    const text = await api(u.ch, '/api/view?pkG=' + pkGOf[user], null, { raw: true });
    if (JSON.parse(text).state.balanceState.stateVersion >= ack.stateVersion) return text;
    await sleep(1000);
  }
  throw Error(`${user}: head did not reach version ${ack.stateVersion}`);
}

async function join(user) {
  const u = USERS[user];
  await once('seed-' + user, async () => crypto.randomBytes(32).toString('hex'));
  wallet.keygen(read('seed-' + user));
  const contribution = await once('join-input-' + user, async () => wallet.genesisContribution('0', u.address));
  const t0 = Date.now();
  // J1-05: off the devnet a join carries the exit address's personal_sign over the join text
  // (anvil signs for its unlocked dev accounts, as a browser wallet does for the user).
  // The proof names this site and its time and expires after ten minutes: made with the join.
  await once('join-' + user, async () => {
    const { joinProofMessage } = require('../../../node/common/wallet-join-identity');
    const issued = Math.floor(Date.now() / 1000);
    const message = joinProofMessage({ chainId: Number(cast('chain-id')), rollup: (await api(u.ch, '/api/deployment')).rollup, channel: u.ch, pkG: contribution.pkG,
      recipient: u.address, site: new URL(base).host, issued });
    const signature = JSON.parse(cast('rpc', 'personal_sign', '0x' + Buffer.from(message, 'utf8').toString('hex'), u.address));
    return api(u.ch, '/api/init', { ...contribution, joinProof: { signature, issued } });
  });
  const report = await load(user);
  log(`join ${user} -> ch${u.ch} slot ${report.slot} (${((Date.now() - t0) / 1000).toFixed(1)}s)`);
  return report;
}

// msg.value of a native deposit: the amount plus the rollup's non-refundable `depositFee()`.
function depositValue(rollup, amount) {
  return String(BigInt(amount) + BigInt(cast('call', rollup, 'depositFee()(uint256)').split(/\s+/)[0]));
}

async function deposit(user, amount, tag) {
  const u = USERS[user];
  const report = await load(user);
  const info = await api(u.ch, '/api/deposit-info');
  if (Number(info.chainId) !== Number(cast('chain-id'))) throw Error('deposit-info chainId differs from the chain');
  const tx = await once(tag + '-tx', async () => JSON.parse(cast('send', info.rollup, 'deposit(bytes32,uint32,uint256,bytes32)',
    info.depositRecipient, '0', amount, '0x' + '00'.repeat(32), '--value', depositValue(info.rollup, amount), '--unlocked', '--from', u.address, '--json')));
  if (tx.status !== '0x1') throw Error(`${tag}: L1 deposit reverted`);
  await once(tag + '-ticket', () => api(u.ch, '/api/ticket/deposit', { amount, depositor: u.address, txHash: tx.transactionHash, recipientSlot: report.slot, tokenIndex: 0 }).catch(e => ({ ticketError: e.message })));
  const t0 = Date.now();
  await once(tag + '-import', async () => {
    for (;;) {
      try { return await api(u.ch, '/api/import-deposit', { recipientSlot: report.slot, txHash: tx.transactionHash }); }
      catch (e) {
        // Waits, not failures: the chain's confirmation depth and the deposit queue.
        if (!/confirmation|queued behind/i.test(e.message)) throw e;
        if (Date.now() - t0 > 40 * 60 * 1000) throw e;
        await sleep(3000);
      }
    }
  });
  log(`deposit ${tag}: ${user} ${amount} imported (${((Date.now() - t0) / 1000).toFixed(1)}s)`);
}

// An L1 deposit whose sender never asks the relay to import it (a closed browser, a stranger,
// an account that never joined). The relay must still consume it in order.
async function depositWithoutImport(from, recipient, amount, tag) {
  const info = await api(7, '/api/deposit-info');
  const tx = await once(tag + '-tx', async () => JSON.parse(cast('send', info.rollup, 'deposit(bytes32,uint32,uint256,bytes32)',
    recipient, '0', amount, '0x' + '00'.repeat(32), '--value', depositValue(info.rollup, amount), '--unlocked', '--from', from, '--json')));
  if (tx.status !== '0x1') throw Error(`${tag}: L1 deposit reverted`);
  log(`deposit ${tag}: ${amount} to ${recipient.slice(0, 10)}… from ${from.slice(0, 10)}… (no import request)`);
  return tx.transactionHash;
}

// Poll the user's channel tickets until `done` holds for its partial withdrawal; log each phase.
async function waitWithdrawal(ch, done, what) {
  let last = '';
  for (const t0 = Date.now(); Date.now() - t0 < 4 * 3600 * 1000;) {
    let tickets;
    // The settlement outlives relay restarts; keep following it across one.
    try { tickets = (await api(ch, '/api/tickets')).concat(await api(ch, '/api/tickets/history')); }
    catch (e) { if (e.status) throw e; await sleep(10 * 1000); continue; }
    const ticket = tickets.find(t => t.type === 'partial_withdrawal' && !t.retired);
    const settle = (ticket && ticket.steps && ticket.steps.settle) || {};
    const now = ticket ? `${ticket.status}/${settle.phase || '-'}${settle.error ? ' (retrying: ' + settle.error.slice(0, 160) + ')' : ''}` : 'none';
    if (now !== last) { log(`withdrawal ${now}`); last = now; }
    if (ticket && done(ticket)) return ticket;
    await sleep(10 * 1000);
  }
  throw Error('withdrawal did not reach ' + what);
}

// After a (re)start the relay offers withdrawals only once it has checked the operator's L1 funds;
// a resumed run reaches the burn within seconds, so wait for that check like for deposits above.
async function untilWithdrawalsOffered(ch) {
  for (let i = 0; ; i++) {
    const health = await api(ch, '/api/health');
    if (health.capabilities.partialWithdrawal === true) return;
    const why = (health.unavailable || {}).partialWithdrawal || '';
    if (!/still checking/.test(why) || i >= 300) throw Error('the relay offers no withdrawals: ' + why);
    await sleep(1000);
  }
}

async function withdraw(user, amount, tag) {
  const u = USERS[user];
  await untilWithdrawalsOffered(u.ch);
  const t0 = Date.now();
  await once(tag + '-burn', async () => {
    // Persisted like a send's payload: a run resumed after a crash must re-send the SAME burn (the
    // relay answers its replay from the durable record), never build a second one on the old head.
    const before = await once(tag + '-burn-before', async () => ({ balance: String((await load(user)).balance) }));
    let builtHere = false;
    const payload = await once(tag + '-burn-payload', async () => {
      builtHere = true;
      await load(user);
      const head = await api(u.ch, '/api/base-head');
      const built = wallet.burnSend(amount, u.address, 0, head.nonce);
      return { debitPayload: built.debitPayload, transferDescriptor: built.transferDescriptor };
    });
    if (payload.debitPayload.proposedNextState) throw Error('a delegate burn must be slim');
    const ack = await untilBacked(() => api(u.ch, '/api/cosign-burn', { ...payload, amount, recipient: u.address }), `withdraw ${tag}`);
    const view = await viewAtLeast(user, ack);
    // The wallet that built the burn commits its pending debit; a resumed run (a new process with no
    // pending debit) adopts the burned head's view of its slot instead.
    const evidence = await creditEvidence(wallet, u.ch, view);
    const after = builtHere ? wallet.finalize(view, evidence) : wallet.importView(view, evidence);
    if (BigInt(after.balance) !== BigInt(before.balance) - BigInt(amount)) throw Error('burn debit not installed in the view');
    log(`withdraw ${tag}: ${user} burned ${amount} to ${u.address}`);
    return { at: Date.now() };
  });
  // A burn is an inter-channel send: the channel is never held. The burner keeps sending right
  // away, in the channel and to another channel, while the burn is being settled on L1; the payout
  // proof is then anchored at a later head than the burn block.
  const during = USERS[user].ch === 7 ? { intra: 'C', inter: 'B' } : { intra: null, inter: 'A' };
  if (during.intra) await sendIntra(user, during.intra, ETH(0.001), tag + '-during-intra');
  await sendInter(user, during.inter, ETH(0.001), tag + '-during-inter');
  const ready = await waitWithdrawal(u.ch, t => ['claim_pending', 'settle_done'].includes(t.status), 'its payout');
  const claim = ready.params.claim;
  if (!claim || claim.recipient.toLowerCase() !== u.address || claim.amount !== amount) throw Error('unexpected payout claim ' + JSON.stringify(claim));
  // The recipient pulls the credited payout with its own account.
  const pull = await once(tag + '-pull', async () => {
    const before = BigInt(cast('balance', u.address));
    const receipt = JSON.parse(cast('send', claim.to, claim.data, '--unlocked', '--from', u.address, '--json'));
    if (receipt.status !== '0x1') throw Error('payout pull reverted');
    const after = BigInt(cast('balance', u.address));
    if (after - before + BigInt(receipt.gasUsed) * BigInt(receipt.effectiveGasPrice) !== BigInt(amount)) throw Error('recipient did not receive the exact payout');
    return receipt;
  });
  await once(tag + '-confirmed', () => api(u.ch, '/api/pw-claim-confirm', { txHash: pull.transactionHash }));
  await waitWithdrawal(u.ch, t => t.status === 'settle_done', 'settled');
  // Every blob post is backed by the operator's prepaid posting bond; the finalization must have
  // released all of them, leaving the whole bond withdrawable (nothing unfinalized locks it).
  const rollup = (await api(u.ch, '/api/deployment')).rollup.toLowerCase();
  // The CLI journals its L1 publications in proof-da-output/ beside the contracts directory.
  const outputs = process.env.REHEARSAL_PROOF_DA_DIR || path.join(directory, '..', 'proof-da-output');
  const journals = fs.readdirSync(outputs).filter(d => d.startsWith('wallet-validity-0x'))
    .map(d => path.join(outputs, d, 'posts.json')).filter(f => fs.existsSync(f))
    .map(f => JSON.parse(fs.readFileSync(f))).filter(j => j.rollup.toLowerCase() === rollup);
  if (!journals.length) throw Error('no validity posting journal for this rollup');
  const posts = journals.reduce((n, j) => n + j.rounds.length, 0);
  for (const submitter of new Set(journals.map(j => j.submitter.toLowerCase()))) {
    const [bond, posted, released] = cast('call', rollup, 'bonds(address)(uint96,uint48,uint48)', submitter)
      .split('\n').map(line => line.trim().split(/\s+/)[0]);
    if (posted !== released) throw Error(`the operator's bond still locks ${BigInt(posted) - BigInt(released)} unfinalized posts`);
    log(`withdraw ${tag}: the operator's bond holds ${bond} wei, all of it released (${posted} posts)`);
  }
  log(`withdraw ${tag}: ${user} received ${amount} on L1 (${((Date.now() - t0) / 60000).toFixed(1)} min); `
    + `${posts} posts, all released from the bond`);
}

async function sendIntra(from, to, amount, tag) {
  const f = USERS[from], t = USERS[to];
  if (f.ch !== t.ch) throw Error('intra-channel send needs one channel');
  const toSlot = (await load(to)).slot;
  const recipient = await api(f.ch, '/api/member?slot=' + toSlot);
  const payload = await once(tag + '-payload', async () => { await load(from); return wallet.send(null, recipient, amount); });
  if (payload.proposedNextState || payload.members || payload.record) throw Error('a delegate send must be slim');
  const t0 = Date.now();
  await once(tag + '-result', () => untilBacked(() => api(f.ch, '/api/cosign', payload), `send ${tag}`));
  log(`send ${tag}: ${from} -> ${to} ${amount} (${((Date.now() - t0) / 1000).toFixed(1)}s)`);
}

async function sendInter(from, to, amount, tag) {
  const f = USERS[from], t = USERS[to];
  const payload = await once(tag + '-payload', async () => {
    const toSlot = (await load(to)).slot;
    const member = await api(t.ch, '/api/member?slot=' + toSlot);
    await load(from);
    const head = await api(f.ch, '/api/base-head');
    const built = wallet.sendInterChannel(t.ch, toSlot, amount, { regevPk: member.regevPk, pkG: member.pkG }, 0, head.nonce);
    return { debitPayload: built.debitPayload, transferDescriptor: built.transferDescriptor };
  });
  const t0 = Date.now();
  await once(tag + '-result', () => untilBacked(() => api(f.ch, '/api/inter/send', payload), `send ${tag}`));
  // Since 2026-12-18 the send returns once the SOURCE debit is durable; the destination imports
  // the credit only after the source block is posted on L1 (minutes here). Everything below is
  // about the destination, so wait for the import first.
  await once(tag + '-imported', async () => {
    const txHash = payload.transferDescriptor.txHash;
    const deadline = Date.now() + 40 * 60 * 1000;
    for (;;) {
      const pending = await api(t.ch, '/api/inter/pending');
      if (!(pending.incomingCredits || []).some(c => c.txHash === txHash)) return { at: Date.now() };
      if (Date.now() > deadline) throw Error(`send ${tag}: credit ${txHash} was not imported by channel ${t.ch} within 40 min (is the source block posted?)`);
      await sleep(5000);
    }
  });
  // A repeated delivery of the same transfer must not credit twice (checked once, right after it
  // landed: a resumed run may meet the channel paused by a later withdrawal).
  await once(tag + '-replayed', async () => {
    const toPkG = pkGOf[to] || wallet.keygen(read('seed-' + to)).pkG;
    const headOf = async () => JSON.parse(await api(t.ch, '/api/view?pkG=' + toPkG, null, { raw: true })).state.digest;
    const before = await headOf();
    await untilBacked(() => api(f.ch, '/api/inter/send', payload), `send ${tag} replay`);
    if (await headOf() !== before) throw Error('duplicate delivery advanced the destination');
    return { at: Date.now() };
  });
  log(`send ${tag}: ${from}(ch${f.ch}) -> ${to}(ch${t.ch}) ${amount} (${((Date.now() - t0) / 1000).toFixed(1)}s)`);
}

// Checkpointed like every other step: a resumed run does not re-check a stage it has passed.
async function expectBalances(expected, tag) {
  await once(tag, async () => {
    for (const [user, amount] of Object.entries(expected)) {
      const report = await load(user);
      if (report.balance !== amount) throw Error(`${user} balance ${report.balance} != expected ${amount}`);
    }
    log('balances ok', JSON.stringify(expected));
    return expected;
  });
}

async function restartRelay() {
  if (!process.env.REHEARSAL_RESTART) return;
  await once('restart', async () => {
    log('restarting the relay');
    cp.execSync(process.env.REHEARSAL_RESTART, { stdio: 'inherit' });
    for (let i = 0; i < 600; i++) {
      try { await api(7, '/api/health'); return { at: Date.now() }; } catch (_) { await sleep(1000); }
    }
    throw Error('relay did not come back');
  });
}

(async () => {
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  if (cast('chain-id') === '31337') throw Error('this acceptance is for the public-chain path; use wallet-tail-e2e.js on devnet');
  // The relay checks at startup that its rollup can finalize the producer's blocks, and offers a
  // deposit target only then: a rollup that cannot would lock every deposit (no refund path).
  let health = await api(7, '/api/health');
  for (let i = 0; i < 60 && !health.capabilities.deposit && /still checking/.test(health.unavailable.deposit || ''); i++) {
    await sleep(1000);
    health = await api(7, '/api/health');
  }
  log('relay', JSON.stringify(health));
  if (health.capabilities.deposit !== true) throw Error('the relay offers no deposits on a verified rollup: ' + health.unavailable.deposit);
  await wallet.initialize();
  // hunt-3 H1-C3: bind the wallet session to the deployment (this chain, the relay's rollup)
  // before it imports any head, as wallet-live.html does.
  wallet.setDeployment({ chainId: cast('chain-id'), rollup: (await api(7, '/api/deployment')).rollup });

  // Users join operator-bootstrapped, settlement-ACTIVE channels (none creates one).
  await join('A');
  await join('B');
  await deposit('A', ETH(0.01), 'dep-A');
  await deposit('B', ETH(0.01), 'dep-B');
  // A second user joins channel 7 after its first deposit.
  await join('C');
  // Three deposits nobody imports sit in the rollup's sequence ahead of C's: B's own (a closed
  // browser), one to a recipient that is no channel of this relay, and one to channel 7 from an
  // account that never joined. None may block C, and B's must reach B without B asking.
  const info8 = await api(8, '/api/deposit-info');
  await depositWithoutImport(USERS.B.address, info8.depositRecipient, ETH(0.001), 'abandoned-B');
  await depositWithoutImport(OUTSIDER, '0x' + '5e'.repeat(32), ETH(0.001), 'foreign');
  const info7 = await api(7, '/api/deposit-info');
  const outsiderTx = await depositWithoutImport(OUTSIDER, info7.depositRecipient, ETH(0.001), 'outsider-7');
  await deposit('C', ETH(0.005), 'dep-C');
  await expectBalances({ A: ETH(0.01), B: ETH(0.011), C: ETH(0.005) }, 'balances-1');
  // The outsider's deposit is not credited to any joined user; the relay says it is held.
  await once('outsider-7-import', async () => {
    try { await api(7, '/api/import-deposit', { recipientSlot: 4, txHash: outsiderTx }); }
    catch (e) { if (/held by the channel operator/.test(e.message)) return { held: true }; throw e; }
    throw Error('an outsider deposit must not be credited to a joined slot');
  });

  await sendIntra('A', 'C', ETH(0.002), 'a-c');
  await sendInter('A', 'B', ETH(0.003), 'a-b');
  // A has sent; it must still receive a transfer and a deposit (the receive-after-send window).
  await sendInter('B', 'A', ETH(0.001), 'b-a');
  await deposit('A', ETH(0.001), 'dep-A2');
  await expectBalances({ A: ETH(0.007), B: ETH(0.013), C: ETH(0.007) }, 'balances-2');

  await restartRelay();
  await sendIntra('C', 'A', ETH(0.001), 'c-a');
  await sendInter('B', 'C', ETH(0.002), 'b-c');
  await expectBalances({ A: ETH(0.008), B: ETH(0.011), C: ETH(0.008) }, 'balances-3');
  // A burns 0.002 and, while it settles, sends 0.001 to C and 0.001 to B.
  await withdraw('A', ETH(0.002), 'pw-A');
  await expectBalances({ A: ETH(0.004), B: ETH(0.012), C: ETH(0.009) }, 'balances-4');
  await sendIntra('C', 'A', ETH(0.001), 'c-a-2');
  await expectBalances({ A: ETH(0.005), B: ETH(0.012), C: ETH(0.008) }, 'balances-5');
  save('success', { at: new Date().toISOString() });
  log('SUCCESS: joins onto bound channels, in-order deposits with abandoned/foreign/outsider ones, intra/inter sends, receive-after-send, restart, partial withdrawal paid on L1 while its channel kept sending');
})().catch(error => { console.error(error.stack || error); process.exitCode = 1; });
