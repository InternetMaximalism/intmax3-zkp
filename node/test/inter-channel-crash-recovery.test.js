'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');

// Inter-channel transfers run in TWO phases since 2026-12-18 (hunt-2 T1-5): the send signs and
// commits the SOURCE debit and returns; the DESTINATION imports the credit later, once its own
// signer reads on L1 that the source block is posted (`cosign-inter-credit`, exit status 3 while
// it is not). The CLI, the producer and the balance service are mocked here; what is under test
// is the orchestration: what runs when, what is durable, what resumes after a crash.

const TX = `0x${'ab'.repeat(32)}`;
const TX2 = `0x${'cd'.repeat(32)}`;
const stem = (tx) => tx.slice(2).toLowerCase();

function harness() {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'intmax-inter-route-'));
  const handlers = new Map();
  const calls = { cli: 0, credit: 0, post: 0, settle: 0, sync: 0, artifact: 0, receive: 0, install: 0 };
  const flushed = [];
  const events = [];
  const router = { post(route, handler) { handlers.set(route, handler); } };
  const wc = (ch, name) => path.join(work, `ch${ch}`, name);
  const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));
  const writeJson = (file, value) => {
    if (cliMock.failHandoffWrite && /\.handoff\.json$/.test(file)) throw new Error('ENOSPC: handoff not written');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(value));
  };
  const stableRequestId = (_kind, body) => `inter:${JSON.stringify(body)}`;
  const packagePath = (tx) => wc(8, path.join('pending_inter_credits', `${stem(tx)}.json`));
  const handoffPath = (tx) => wc(8, path.join('pending_inter_credits', `${stem(tx)}.handoff.json`));
  // What the destination-side CLI leaves once it applied a credit.
  const destinationApplied = (tx) => ({
    aHead: { channelId: 7, digest: `after-${stem(tx).slice(0, 2)}` },
    bFundImportState: { channelId: 8, digest: 'dest-import' },
    bBundleApplyState: { channelId: 8, digest: 'dest-apply' },
    bSnapshot: { channelId: 8, digest: 'dest' },
  });

  const cliMock = {
    wc,
    readJson,
    writeJson,
    refuseNext: null, // set to an Error to make the next signing command fail before it commits
    // What the destination's signer reads on L1: is the source block posted?
    posted: false,
    creditRefusals: {}, // tx stem -> Error: a refusal of that credit that is NOT "not posted yet"
    // The periodic sweep's one cheap L1 read (H5-06): the Rollup's posted block count.
    RPC: 'http://rpc.invalid', rollupOf: () => `0x${'11'.repeat(20)}`, l1Block: 0, l1Reads: 0,
    sh(bin, args) {
      assert.deepEqual([bin, args[0], args[2]], ['cast', 'call', 'blockNumber()(uint64)']);
      cliMock.l1Reads += 1;
      if (cliMock.l1Block === null) throw new Error('rpc down');
      return `${cliMock.l1Block}\n`;
    },
    cli(ch, args, env) {
      if (args[0] === 'recover-inter-transfers') { calls.recover = (calls.recover || 0) + 1; return; }
      if (args[0] === 'cosign-inter-credit') {
        // Phase 2, in the DESTINATION's directory, with the signer's own journal for anchoring.
        assert.equal(ch, 8);
        assert.ok(flushed.includes(8), 'the destination flushes its own pending work before it signs a credit');
        assert.match(args[1], /^pending_inter_credits\/[0-9a-f]{64}\.json$/);
        assert.equal(args.some(a => a.startsWith('--source-block')), false, 'the signer reads the kit\'s own anchor block');
        calls.creditArgs = args;
        assert.equal(env && env.INTMAX_SIGNER_PRODUCER_JOURNAL, 'journal.json');
        calls.credit += 1;
        events.push('credit');
        const refusal = cliMock.creditRefusals[path.basename(args[1], '.json')];
        if (refusal) throw refusal;
        if (!cliMock.posted) {
          throw Object.assign(new Error('Command failed'), {
            status: 3,
            ...(cliMock.pendingCause ? { stdout: `noise\n${JSON.stringify({ applied: false, pending: true, cause: cliMock.pendingCause, reason: `why ${cliMock.pendingCause}` })}\n` } : {}),
            stderr: 'inter-channel credit not applied yet (nothing signed, nothing written): CREDIT SOURCE NOT POSTED: the Rollup records no signed head for block 1',
          });
        }
        const file = wc(8, args[1]);
        const pkg = readJson(file);
        fs.rmSync(file);
        writeJson(wc(8, 'incoming_inter_transfer.json'), destinationApplied(pkg.txHash));
        writeJson(wc(8, 'incoming_inter_transfer_recovery.json'), {
          sourceChannelId: 7, producerRequestId: pkg.producerRequestId,
          debitPayload: pkg.debitPayload, descriptor: pkg.descriptor,
        });
        return;
      }
      if (cliMock.refuseNext && args[0] === 'cosign-inter-transfer') { const e = cliMock.refuseNext; cliMock.refuseNext = null; calls.cli += 1; throw e; }
      assert.equal(args[0], 'cosign-inter-transfer');
      assert.ok(flushed.includes(8), 'destination WAL/head recovery precedes cross-channel signing');
      assert.equal(ch, 7);
      const requestFlag = args.find(a => a.startsWith('--producer-request-id='));
      assert.ok(requestFlag, 'the package for the destination retains the exact producer request identity');
      calls.cli += 1;
      events.push('debit');
      // Phase 1: the source is signed and committed; the destination gets a PACKAGE, nothing else.
      const descriptor = readJson(wc(7, 'inter_descriptor.json'));
      const debitPayload = readJson(wc(7, 'inter_debit_payload.json'));
      const pendingCredit = {
        txHash: descriptor.txHash, sourceChannelId: 7, destinationChannelId: 8,
        producerRequestId: requestFlag.slice('--producer-request-id='.length),
        descriptor, debitPayload,
        sourceHead: { channelId: 7, digest: debitPayload.proposedNextState.digest },
      };
      writeJson(wc(7, 'inter_transfer.json'), { aHead: pendingCredit.sourceHead, pendingCredit });
      writeJson(packagePath(descriptor.txHash), pendingCredit);
    },
  };

  // The source's validity publication: started by the send, and started again by every import
  // attempt that finds the source block not posted. api/lib/inter-channel-send.js requires
  // wallet-l1 lazily, at call time, after `Module._load` below is restored, so the stand-in goes
  // into the module cache (this file runs in its own process; each harness installs its own).
  const publishCalls = [];
  const walletL1Path = path.resolve(__dirname, '../../api/lib/wallet-l1.js');
  require.cache[walletL1Path] = {
    id: walletL1Path, filename: walletL1Path, loaded: true,
    exports: {
      publishLater: (ch, why) => { publishCalls.push({ ch, why }); return Promise.resolve(null); },
      publishPending: () => null,
      sourceValidityDirs: () => cliMock.validityDirs || [],
    },
  };

  // The standby shipments (same lazy require as wallet-l1 above).
  const replicaCalls = [];
  const replicaPath = path.resolve(__dirname, '../../api/lib/live-replica.js');
  require.cache[replicaPath] = {
    id: replicaPath, filename: replicaPath, loaded: true,
    exports: { replicate: (ch, why) => { replicaCalls.push({ ch, why }); return Promise.resolve({ skipped: 'test' }); } },
  };

  const originalLoad = Module._load;
  Module._load = function mockedLoad(request, parent, isMain) {
    if (request === 'express') return { Router: () => router };
    if (request === '../lib/lock') return { withLocks: (_channels, fn) => Promise.resolve().then(fn) };
    if (request === '../lib/producer-head' || request === './producer-head') {
      return {
        flushPublishedHead: async ch => {
          flushed.push(ch);
          events.push(`flush:${ch}`);
          // The destination's flush is what finishes a signed credit (live receive + exit kit),
          // from the recovery sidecar the CLI wrote (`recoverIncomingHead`).
          if (ch === 8 && fs.existsSync(wc(8, 'incoming_inter_transfer.json')) && !flushPublishedHeadState.received) {
            if (flushPublishedHeadState.failReceive) throw new Error('daemon down');
            assert.ok(fs.existsSync(wc(8, 'incoming_inter_transfer_recovery.json')));
            flushPublishedHeadState.received = true;
            calls.receive += 1;
            calls.install += 1;
          }
          return null;
        },
      };
    }
    if (request === '../lib/exit-kit' || request === './exit-kit') {
      // The pre-sign exit-kit wrapper is one CLI signing round from the route's point of view.
      return {
        cliWithPreparedExitKit: async (ch, args, env) => cliMock.cli(ch, args, env),
        acknowledgePreparedExitKit: () => {},
        debitRequestId: (id) => `${id}:exit-kit`,
        signerJournalEnv: () => ({ INTMAX_SIGNER_PRODUCER_JOURNAL: 'journal.json' }),
        OPERATION_FILE: 'exit_kit_operation.json',
        installHeadExitKit: async (channelId) => {
          // The send installs only the SOURCE's kit; the destination's is installed by its own
          // flush. A direct destination install happens only for a legacy (pre-split) result.
          assert.ok(channelId === 7 || channelId === 8, `unexpected kit install for channel ${channelId}`);
          calls.install += 1;
          if (channelId === 7) calls.installSource = (calls.installSource || 0) + 1;
          else calls.installDestinationDirect = (calls.installDestinationDirect || 0) + 1;
        },
      };
    }
    if (request === '../lib/cli' || request === './cli') return cliMock;
    if (request === '../lib/block-producer' || request === './block-producer') {
      return {
        stableRequestId,
        authoritativeBaseNonceEnv: async () => ({ INTMAX_LIVE_BASE_NONCE: '0' }),
        postInterChannel: async (_state, _debit, _descriptor, requestId) => {
          calls.post += 1;
          events.push('post');
          return { requestId, blockNumber: 1 };
        },
        syncOffchainHeads: async () => { calls.sync += 1; return { ok: true }; },
        liveSettleInterChannel: async () => { calls.settle += 1; return { baseNonce: 1 }; },
        liveAbandonPreparedExitKit: async (_ch, requestId) => { calls.abandon = (calls.abandon || 0) + 1; calls.abandoned = requestId; },
        liveSendArtifact: async () => { calls.artifact += 1; return { proof: 'source' }; },
        // Reached only for a result an older build left behind (both destination states signed).
        liveReceiveInterChannel: async (channelId, body) => {
          calls.legacyReceive = (calls.legacyReceive || 0) + 1;
          assert.equal(channelId, 8);
          assert.equal(body.fundImportState.digest, 'dest-import');
          assert.equal(body.destinationSnapshot.digest, 'dest');
          return { baseNonce: 1, destination: true };
        },
      };
    }
    return originalLoad.call(this, request, parent, isMain);
  };
  const flushPublishedHeadState = { received: false, failReceive: false };
  let lib = null;
  try {
    const routePath = path.resolve(__dirname, '../../api/routes/inter-channel.js');
    // The route delegates to api/lib/inter-channel-send.js. Clear BOTH from the module cache so
    // re-requiring the route re-runs the shared module's requires under THIS harness's Module._load
    // mock — otherwise the cached shared module keeps the previous harness's mocked wc/producer and
    // reads a stale (empty) work dir.
    const sharedPath = path.resolve(__dirname, '../../api/lib/inter-channel-send.js');
    delete require.cache[sharedPath];
    delete require.cache[routePath];
    require(routePath);
    lib = require(sharedPath);
  } finally {
    Module._load = originalLoad;
  }

  const bodyFor = (digest, txHash) => ({
    debitPayload: { proposedNextState: { digest } },
    transferDescriptor: {
      destinationChannelId: 8,
      recipientSlot: 1,
      txHash,
      interChannelTx: { tokenIndex: 0, baseNonce: 0 },
    },
    tokenIndex: 0,
  });
  const body = bodyFor('after', TX);
  const requestIdOf = (b) => stableRequestId('inter', {
    ch: 7, debitPayload: b.debitPayload, transferDescriptor: b.transferDescriptor,
  });
  const requestId = requestIdOf(body);

  // Let the send's un-awaited "after the publication" hook (an immediate phase 2 attempt) run.
  const settle = async () => { for (let i = 0; i < 8; i += 1) await new Promise(resolve => setImmediate(resolve)); };

  async function call(route, ch, requestBody) {
    const response = {
      statusCode: 200,
      body: null,
      status(code) { this.statusCode = code; return this; },
      json(value) { this.body = value; return this; },
    };
    handlers.get(route)({ params: { ch: String(ch) }, body: requestBody }, response);
    await settle();
    return response;
  }
  const invoke = (requestBody = body) => call('/send', 7, requestBody);
  const receive = () => call('/receive', 8, {});

  // What a crash between `cosign-inter-transfer` and the daemon phases leaves behind.
  function signedButNotAdmitted(b = body) {
    writeJson(wc(7, 'inter_operation.json'), { producerRequestId: requestIdOf(b), status: 'prepared', createdAt: 1 });
    writeJson(wc(7, 'inter_debit_payload.json'), b.debitPayload);
    writeJson(wc(7, 'inter_descriptor.json'), b.transferDescriptor);
    const pendingCredit = {
      txHash: b.transferDescriptor.txHash, sourceChannelId: 7, destinationChannelId: 8,
      producerRequestId: requestIdOf(b), descriptor: b.transferDescriptor, debitPayload: b.debitPayload,
      sourceHead: { channelId: 7, digest: b.debitPayload.proposedNextState.digest },
    };
    writeJson(wc(7, 'inter_transfer.json'), { aHead: pendingCredit.sourceHead, pendingCredit });
    writeJson(packagePath(b.transferDescriptor.txHash), pendingCredit);
  }

  return {
    work, calls, publishCalls, replicaCalls, events, flushed, wc, writeJson, readJson, body, bodyFor, requestId, requestIdOf,
    invoke, receive, lib, cliMock, packagePath, handoffPath, signedButNotAdmitted,
    flushPublishedHeadState,
  };
}

const cleanup = (t, h) => t.after(() => fs.rmSync(h.work, { recursive: true, force: true }));

test('the send returns once the source debit is durable and its block is admitted; the credit is pending', async t => {
  const h = harness(); cleanup(t, h);
  const sent = await h.invoke();
  assert.equal(sent.statusCode, 200);
  assert.equal(sent.body.sourceHead.digest, 'after');
  assert.equal(sent.body.destSnapshot, null, 'no destination state exists at send time');
  assert.deepEqual(
    { status: sent.body.credit.status, destination: sent.body.credit.destinationChannelId, tx: sent.body.credit.txHash, block: sent.body.credit.sourceBlockNumber },
    { status: 'pending', destination: 8, tx: TX, block: 1 },
  );
  assert.equal(sent.body.blockReceipt.blockNumber, 1);
  // Source side: signed once, admitted, settled, its kit installed. Nothing of the destination
  // was synced, received or installed, and no destination artifact exists.
  assert.deepEqual([h.calls.cli, h.calls.post, h.calls.settle, h.calls.installSource], [1, 1, 1, 1]);
  assert.deepEqual([h.calls.sync, h.calls.receive, h.calls.legacyReceive || 0, h.calls.installDestinationDirect || 0], [0, 0, 0, 0]);
  assert.equal(fs.existsSync(h.wc(8, 'incoming_inter_transfer.json')), false);
  assert.equal(fs.existsSync(h.wc(8, 'incoming_inter_transfer_recovery.json')), false);
  assert.equal(h.readJson(h.wc(7, 'inter_operation.json')).status, 'completed');
  assert.equal(h.lib.pendingInterTransfer(7), null, 'the source channel has nothing pending');
  // The destination holds everything phase 2 needs: the package and the handoff.
  const handoff = h.readJson(h.handoffPath(TX));
  assert.deepEqual(
    { source: handoff.sourceChannelId, request: handoff.producerRequestId, block: handoff.blockReceipt.blockNumber, slot: handoff.recipientSlot },
    { source: 7, request: h.requestId, block: 1, slot: 1 },
  );
  // The send's own "after the publication" attempt found the block not posted and left it there.
  assert.equal(h.calls.credit, 1);
  const [pending] = h.lib.pendingInterCredits(8);
  assert.deepEqual(
    { tx: pending.txHash, status: pending.status, source: pending.sourceChannelId, slot: pending.recipientSlot },
    { tx: TX, status: 'awaiting_post', source: 7, slot: 1 },
  );
  assert.ok(h.events.indexOf('post') < h.events.indexOf('credit'), 'the block is admitted before any import attempt');
});

test('the credit is retried while the source block is not posted, then imported; a retry of the send re-signs nothing', async t => {
  const h = harness(); cleanup(t, h);
  const first = await h.invoke();
  assert.equal(first.body.credit.status, 'pending');
  // Not posted: every attempt is refused by the destination's signer and changes nothing.
  for (let i = 0; i < 2; i += 1) {
    const r = await h.receive();
    assert.equal(r.statusCode, 200);
    assert.deepEqual(r.body.results.map(x => x.status), ['awaiting_post']);
    assert.match(r.body.results[0].reason, /CREDIT SOURCE NOT POSTED/);
    assert.deepEqual(r.body.pending.map(x => x.status), ['awaiting_post']);
  }
  assert.equal(h.calls.credit, 3);
  assert.ok(fs.existsSync(h.packagePath(TX)) && fs.existsSync(h.handoffPath(TX)));
  assert.equal(h.readJson(h.handoffPath(TX)).lastStatus, 'awaiting_post');
  assert.equal(h.calls.receive, 0);
  // A source that is not served from this working tree is not this host's to publish.
  const publishedBefore = h.publishCalls.length;
  assert.ok(h.publishCalls.every(p => p.ch === 7 && p.why === 'inter-channel debit'), JSON.stringify(h.publishCalls));
  // The source IS served here: an attempt that finds the block not posted starts the source's
  // publication again (the one started by the send may have failed or died with a restart).
  h.writeJson(h.wc(7, 'cli_state.json'), {});
  assert.deepEqual((await h.receive()).body.results.map(x => x.status), ['awaiting_post']);
  assert.deepEqual(h.publishCalls.slice(publishedBefore), [{ ch: 7, why: 'an inter-channel credit that waits for this block' }]);
  fs.rmSync(h.wc(7, 'cli_state.json'));
  h.calls.credit -= 1; // the extra attempt above

  // Posted: the destination signs, its flush finishes the live receive and the exit kit.
  h.cliMock.posted = true;
  const imported = await h.receive();
  assert.deepEqual(imported.body.results.map(x => x.status), ['imported']);
  assert.deepEqual(imported.body.pending, []);
  assert.equal(h.calls.credit, 4);
  assert.equal(h.calls.receive, 1);
  assert.equal(fs.existsSync(h.packagePath(TX)), false);
  assert.equal(fs.existsSync(h.handoffPath(TX)), false);
  assert.deepEqual(h.events.slice(-3), ['flush:8', 'credit', 'flush:8'], 'flush, sign the credit, flush again to finish it');
  assert.equal(h.readJson(h.wc(8, 'incoming_inter_transfer_recovery.json')).producerRequestId, h.requestId);

  // Idempotent afterwards: nothing left to import, and an identical HTTP retry of the send
  // returns the journaled response with the CURRENT credit status, without signing again.
  assert.deepEqual((await h.receive()).body.results, []);
  const retry = await h.invoke();
  assert.equal(retry.statusCode, 200);
  assert.equal(retry.body.credit.status, 'imported');
  assert.deepEqual({ ...retry.body, credit: null }, { ...first.body, credit: null });
  assert.deepEqual([h.calls.cli, h.calls.post, h.calls.settle, h.calls.credit], [1, 1, 1, 4]);
});

test('the source channel is not blocked: it sends again while its first credit is still pending', async t => {
  const h = harness(); cleanup(t, h);
  assert.equal((await h.invoke()).statusCode, 200);
  const second = await h.invoke(h.bodyFor('after-2', TX2));
  assert.equal(second.statusCode, 200, 'no 409 behind a credit that waits for L1');
  assert.equal(second.body.sourceHead.digest, 'after-2');
  assert.equal(h.calls.cli, 2);
  assert.deepEqual(h.lib.pendingInterCredits(8).map(c => c.status), ['awaiting_post', 'awaiting_post']);
  assert.deepEqual(h.lib.pendingInterCredits(8).map(c => c.txHash).sort(), [TX, TX2].sort());
  // Both import, oldest first, once posted.
  h.cliMock.posted = true;
  h.flushPublishedHeadState.received = false;
  const r = await h.lib.completePendingInterCredits(8);
  assert.deepEqual(r.map(x => x.status), ['imported', 'imported']);
  assert.deepEqual(h.lib.pendingInterCredits(8), []);
});

test('crash after the destination signed: the next attempt finishes the receive without signing again', async t => {
  const h = harness(); cleanup(t, h);
  await h.invoke();
  h.cliMock.posted = true;
  // The daemon is down when the destination's flush runs: the credit is signed and committed
  // (package gone), the handoff stays.
  h.flushPublishedHeadState.failReceive = true;
  await assert.rejects(h.lib.completePendingInterCredits(8), /daemon down/);
  const credits = h.calls.credit;
  assert.equal(fs.existsSync(h.packagePath(TX)), false);
  assert.ok(fs.existsSync(h.handoffPath(TX)));
  assert.deepEqual(h.lib.pendingInterCredits(8).map(c => c.status), ['importing']);
  // Restart: no second signature, only the receive.
  h.flushPublishedHeadState.failReceive = false;
  const r = await h.lib.completePendingInterCredits(8);
  assert.deepEqual(r.map(x => x.status), ['imported']);
  assert.equal(h.calls.credit, credits, 'the credit is not signed twice');
  assert.equal(h.calls.receive, 1);
  assert.equal(fs.existsSync(h.handoffPath(TX)), false);
});

test('a package that vanished without being applied is never reported imported', async t => {
  const h = harness(); cleanup(t, h);
  await h.invoke();
  fs.rmSync(h.packagePath(TX)); // removed by hand: the destination never signed this credit
  const credits = h.calls.credit;
  const r = await h.lib.completePendingInterCredits(8);
  assert.deepEqual(r.map(x => x.status), ['package_missing']);
  assert.equal(h.calls.credit, credits, 'nothing is signed');
  assert.equal(h.calls.receive, 0);
  assert.ok(fs.existsSync(h.handoffPath(TX)), 'the handoff is kept so the loss stays visible');
  assert.equal(h.readJson(h.handoffPath(TX)).lastStatus, 'package_missing');
});

test('a credit the destination refuses for another reason is reported and kept, and does not hold the next one', async t => {
  const h = harness(); cleanup(t, h);
  await h.invoke();
  await h.invoke(h.bodyFor('after-2', TX2));
  // The first package is refused by the destination's signer (not a "not posted yet").
  h.cliMock.creditRefusals[TX.slice(2)] = Object.assign(new Error('Command failed'), { status: 1, stderr: 'error: inter-channel credit REFUSED: CREDIT SOURCE: sig-cluster commitment differs' });
  h.cliMock.posted = true;
  const r = await h.receive();
  assert.equal(r.statusCode, 200);
  const byTx = Object.fromEntries(r.body.results.map(x => [x.txHash, x]));
  assert.equal(byTx[TX].status, 'refused');
  assert.match(byTx[TX].reason, /REFUSED/);
  assert.equal(byTx[TX2].status, 'imported', 'the credit behind a refused one is still imported');
  assert.ok(fs.existsSync(h.packagePath(TX)) && fs.existsSync(h.handoffPath(TX)), 'the refused credit is kept');
  assert.equal(h.readJson(h.handoffPath(TX)).lastStatus, 'refused');
  assert.deepEqual(r.body.pending.map(x => x.txHash), [TX]);
  assert.equal(h.calls.receive, 1);
});

test('the source side crashed before the handoff: the destination waits, the resumed send hands over', async t => {
  const h = harness(); cleanup(t, h);
  h.signedButNotAdmitted();
  // The package exists (the CLI wrote it with the source commit) but the block is not admitted.
  assert.deepEqual(h.lib.pendingInterCredits(8).map(c => c.status), ['awaiting_source']);
  assert.deepEqual((await h.lib.completePendingInterCredits(8)).map(x => x.status), ['awaiting_source']);
  assert.equal(h.calls.credit, 0, 'no import is attempted before the source block is admitted');

  const pending = h.lib.pendingInterTransfer(7);
  assert.equal(pending.destination, 8);
  assert.equal(pending.signed, true);
  const r = await h.lib.resumePendingInterTransfer(7);
  assert.equal(r.status, 200);
  assert.equal(r.body.sourceHead.digest, 'after');
  assert.equal(r.body.credit.status, 'pending');
  assert.deepEqual([h.calls.cli, h.calls.post, h.calls.settle, h.calls.installSource, h.calls.receive], [0, 1, 1, 1, 0],
    'no re-signing; producer admission, live settle and the SOURCE kit run once; nothing of the destination');
  assert.equal(h.readJson(h.wc(7, 'inter_operation.json')).status, 'completed');
  assert.equal(h.readJson(h.handoffPath(TX)).producerRequestId, h.requestId);
  assert.equal(h.lib.pendingInterTransfer(7), null);
  // A later resume is idempotent (journaled response, no daemon calls).
  assert.equal(await h.lib.resumePendingInterTransfer(7), null);
  assert.equal(h.calls.post, 1);
});

test('a different request cannot overwrite a prepared signed operation', async t => {
  const h = harness(); cleanup(t, h);
  h.writeJson(h.wc(7, 'inter_operation.json'), {
    producerRequestId: 'inter:different', status: 'prepared', createdAt: 1,
  });
  const response = await h.invoke();
  assert.equal(response.statusCode, 409);
  assert.deepEqual(h.calls, { cli: 0, credit: 0, post: 0, settle: 0, sync: 0, artifact: 0, receive: 0, install: 0 });
});

test('nothing pending: resume and import are no-ops that touch nothing', async t => {
  const h = harness(); cleanup(t, h);
  assert.equal(h.lib.pendingInterTransfer(7), null);
  assert.equal(await h.lib.resumePendingInterTransfer(7), null);
  assert.deepEqual(h.lib.pendingInterCredits(8), []);
  assert.deepEqual(await h.lib.completePendingInterCredits(8), []);
  assert.deepEqual([h.calls.cli, h.calls.credit, h.calls.post, h.calls.receive], [0, 0, 0, 0]);
  assert.deepEqual(h.flushed, []);
});

test('signing command died with its PREPARED journal retained: resume rolls the CLI forward, then finishes', async t => {
  const h = harness(); cleanup(t, h);
  h.writeJson(h.wc(7, 'inter_operation.json'), { producerRequestId: h.requestId, status: 'prepared', createdAt: 1 });
  h.writeJson(h.wc(7, 'inter_debit_payload.json'), h.body.debitPayload);
  h.writeJson(h.wc(7, 'inter_descriptor.json'), h.body.transferDescriptor);
  // No inter_transfer.json: the CLI's own roll-forward must run (it recreates the result); here
  // nothing was journaled, so the module signs afresh exactly once.
  const r = await h.lib.resumePendingInterTransfer(7);
  assert.equal(r.status, 200);
  assert.equal(h.calls.recover, 1, 'recover-inter-transfers runs before re-signing');
  assert.deepEqual([h.calls.cli, h.calls.post, h.calls.receive, h.calls.installSource], [1, 1, 0, 1]);
  assert.equal(h.readJson(h.wc(7, 'inter_operation.json')).status, 'completed');
  assert.ok(fs.existsSync(h.handoffPath(TX)));
});

test('a new sender while the previous one is still being signed: resume first, then the new transfer proceeds (no 409)', async t => {
  const h = harness(); cleanup(t, h);
  h.signedButNotAdmitted();
  const other = h.bodyFor('after-2', TX2);
  // While the first transfer's source phase is unfinished, a different request is refused.
  const blocked = await h.invoke(other);
  assert.equal(blocked.statusCode, 409);
  // The pre-send hook: finish the abandoned SOURCE phase, then the new one goes through. The
  // first credit still waits for L1 and does not hold the source.
  assert.equal((await h.lib.resumePendingInterTransfer(7)).status, 200);
  const ok = await h.invoke(other);
  assert.equal(ok.statusCode, 200);
  assert.equal(ok.body.sourceHead.digest, 'after-2');
  assert.equal(h.calls.cli, 1, 'only the new transfer is signed');
  assert.equal(h.calls.receive, 0);
  assert.deepEqual(h.lib.pendingInterCredits(8).map(c => c.txHash).sort(), [TX, TX2].sort());
});

test('a signing refusal before the source commits leaves nothing pending: staged kit abandoned, 409, the next transfer proceeds', async t => {
  const h = harness(); cleanup(t, h);
  h.writeJson(h.wc(7, 'exit_kit_operation.json'), { schemaVersion: 1, status: 'signing' });
  h.cliMock.refuseNext = Object.assign(new Error('Command failed\nerror: insufficient balance'), { stderr: 'error: insufficient balance', status: 1 });
  const refused = await h.invoke(h.body);
  assert.equal(refused.statusCode, 409);
  assert.equal(h.calls.abandon, 1, 'the staged exit-kit block is released');
  assert.equal(h.calls.abandoned, `${h.requestId}:exit-kit`);
  assert.equal(fs.existsSync(h.wc(7, 'inter_operation.json')), false, 'no prepared journal survives a refusal');
  assert.equal(fs.existsSync(h.wc(7, 'exit_kit_operation.json')), false, 'no pre-sign operation survives a refusal');
  assert.equal(h.lib.pendingInterTransfer(7), null);
  assert.deepEqual(h.lib.pendingInterCredits(8), [], 'a refused transfer hands the destination nothing');
  // A different transfer from the same channel is not blocked by the refused one.
  const ok = await h.invoke(h.bodyFor('after-2', TX2));
  assert.equal(ok.statusCode, 200);
});

// ---- transfers an older build left behind (both destination states already signed) -----------

const legacyResult = () => ({
  aHead: { channelId: 7, digest: 'after' },
  bFundImportState: { channelId: 8, digest: 'dest-import' },
  bBundleApplyState: { channelId: 8, digest: 'dest-apply' },
  bSnapshot: { channelId: 8, digest: 'dest' },
});

test('a prepared operation signed by the single-command build still finishes its destination receive', async t => {
  const h = harness(); cleanup(t, h);
  h.writeJson(h.wc(7, 'inter_operation.json'), {
    producerRequestId: h.requestId, status: 'prepared', createdAt: 1,
  });
  h.writeJson(h.wc(7, 'inter_debit_payload.json'), h.body.debitPayload);
  h.writeJson(h.wc(7, 'inter_descriptor.json'), h.body.transferDescriptor);
  h.writeJson(h.wc(7, 'inter_transfer.json'), legacyResult());
  h.writeJson(h.wc(8, 'incoming_inter_transfer.json'), legacyResult());
  const response = await h.invoke();
  assert.equal(response.statusCode, 200);
  assert.equal(response.body.destSnapshot.digest, 'dest');
  assert.equal(response.body.credit, undefined, 'a legacy transfer has no pending credit');
  assert.deepEqual([h.calls.cli, h.calls.post, h.calls.settle, h.calls.sync, h.calls.artifact, h.calls.legacyReceive], [0, 1, 1, 1, 1, 1]);
  assert.equal(h.readJson(h.wc(7, 'inter_operation.json')).status, 'completed');
  // The destination sidecar of the legacy flow is archived from the verified source transfer.
  assert.deepEqual(h.readJson(h.wc(8, 'incoming_inter_transfer_recovery.json')), {
    sourceChannelId: 7, producerRequestId: h.requestId,
    debitPayload: h.body.debitPayload, descriptor: h.body.transferDescriptor,
  });
  // A completed pre-sidecar source operation still finishes this one-time migration on retry.
  fs.rmSync(h.wc(8, 'incoming_inter_transfer_recovery.json'));
  const recovered = await h.invoke();
  assert.equal(recovered.statusCode, 200);
  assert.deepEqual(recovered.body, response.body);
  assert.equal(h.calls.cli, 0, 'source retry does not request another channel signature');
  assert.equal(h.calls.legacyReceive, 2);
  assert.equal(h.readJson(h.wc(8, 'incoming_inter_transfer_recovery.json')).producerRequestId, h.requestId);
  await h.invoke();
  assert.equal(h.calls.legacyReceive, 2, 'subsequent HTTP retry uses the completed operation');
});

// ── hunt-3 H5-01 / H5-02 / H5-06 ───────────────────────────────────────────────────────────────

test('H5-01: a descriptor txHash that is not 0x + 64 hex is refused before anything is signed', async t => {
  const h = harness(); cleanup(t, h);
  for (const txHash of ['ab'.repeat(32), `0x${'ab'.repeat(31)}`, undefined, 7]) {
    const r = await h.invoke(h.bodyFor('after', txHash));
    assert.equal(r.statusCode, 400, String(txHash));
    assert.match(r.body.error, /txHash must be 0x \+ 64 hex/);
  }
  assert.deepEqual([h.calls.cli, h.calls.post, h.calls.settle], [0, 0, 0]);
  assert.equal(fs.existsSync(h.wc(7, 'inter_operation.json')), false, 'no operation was recorded');
  // The channel is not wedged: a well-formed send goes through.
  assert.equal((await h.invoke()).statusCode, 200);
});

test('H5-01: a handoff that cannot be written does not leave the source operation prepared', async t => {
  const h = harness(); cleanup(t, h);
  h.cliMock.failHandoffWrite = true;
  const sent = await h.invoke();
  assert.equal(sent.statusCode, 200);
  assert.equal(h.readJson(h.wc(7, 'inter_operation.json')).status, 'completed');
  assert.equal(h.lib.pendingInterTransfer(7), null, 'the source channel can send again');
  assert.equal(fs.existsSync(h.handoffPath(TX)), false);
  assert.deepEqual(h.lib.pendingInterCredits(8).map(c => c.status), ['awaiting_source'], 'the credit is kept and visible');
  h.cliMock.failHandoffWrite = false;
  assert.equal((await h.invoke(h.bodyFor('after-2', TX2))).statusCode, 200, 'a different transfer is not answered 409');
});

test('H5-02: the admission hook refuses a NEW debit before anything is proposed, never a retry of a signed one', async t => {
  const h = harness(); cleanup(t, h);
  let asked = 0;
  const hooks = { admitNewTransfer: async (ch) => { asked += 1; assert.equal(ch, 7); return { status: 429, body: { code: 'PUBLICATION_BACKLOG' } }; } };
  const refused = await h.lib.interChannelSend(7, h.body, hooks);
  assert.deepEqual([refused.status, refused.body.code, asked], [429, 'PUBLICATION_BACKLOG', 1]);
  assert.deepEqual([h.calls.cli, h.calls.post], [0, 0]);
  assert.equal(fs.existsSync(h.wc(7, 'inter_operation.json')), false);
  assert.equal(fs.existsSync(h.wc(7, 'inter_descriptor.json')), false);
  // A signed-but-not-admitted transfer resumes, and a completed one is answered, without asking.
  h.signedButNotAdmitted();
  assert.equal((await h.lib.interChannelSend(7, h.body, hooks)).status, 200);
  assert.equal((await h.lib.interChannelSend(7, h.body, hooks)).status, 200);
  assert.equal(asked, 1);
});

test('H5-06: the sweep starts no CLI below the source block, reads L1 once, and backs a failed credit off', async t => {
  const h = harness(); cleanup(t, h);
  await h.invoke();
  await h.invoke(h.bodyFor('after-2', TX2));
  const creditsBefore = h.calls.credit; // the sends' own immediate attempts (not posted: exit 3)
  assert.equal(h.readJson(h.handoffPath(TX)).attempts, 2, 'one attempt after each of the two publications');
  // The Rollup is below the source block (1): two pending credits, ONE read, no CLI run.
  h.cliMock.l1Block = 0;
  let results = await h.lib.completePendingInterCredits(8, { sweep: true });
  assert.deepEqual(results.map(r => r.status), ['awaiting_post', 'awaiting_post']);
  assert.deepEqual([h.cliMock.l1Reads, h.calls.credit - creditsBefore], [1, 0]);
  // An unreadable Rollup: no CLI run either.
  h.cliMock.l1Block = null;
  results = await h.lib.completePendingInterCredits(8, { sweep: true });
  assert.match(results[0].reason, /could not be read/);
  assert.equal(h.calls.credit - creditsBefore, 0);
  // The block is there, but each credit's retry time (set by its failed attempt) is not: no CLI.
  h.cliMock.l1Block = 1;
  const handoff = h.readJson(h.handoffPath(TX));
  assert.ok(handoff.nextAttemptAt > Date.now() && handoff.nextAttemptAt <= Date.now() + 60000);
  results = await h.lib.completePendingInterCredits(8, { sweep: true });
  assert.match(results[0].reason, /next attempt at/);
  assert.equal(h.calls.credit - creditsBefore, 0);
  // The delay doubles with every failed attempt and stops at one hour.
  for (const [attempts, expected] of [[1, 60000], [2, 120000], [40, 3600000]]) {
    h.writeJson(h.handoffPath(TX), { ...handoff, attempts, nextAttemptAt: 0 });
    h.writeJson(h.handoffPath(TX2), { ...h.readJson(h.handoffPath(TX2)), nextAttemptAt: Date.now() + 3600000 });
    const before = Date.now();
    await h.lib.completePendingInterCredits(8, { sweep: true }); // source "posted" per the count, the signer still says no
    const after = h.readJson(h.handoffPath(TX));
    assert.equal(after.attempts, attempts + 1);
    assert.ok(after.nextAttemptAt >= before + expected && after.nextAttemptAt <= Date.now() + expected, `attempt ${attempts}`);
  }
  assert.equal(h.calls.credit - creditsBefore, 3, 'only the credit that was due ran');
  // An explicit import (the hook after a publication, POST /receive) is never delayed.
  h.cliMock.posted = true;
  const imported = await h.receive();
  assert.deepEqual(imported.body.results.map(x => x.status), ['imported', 'imported']);
});

// ── hunt-3 H2-06 ───────────────────────────────────────────────────────────────────────────────
test('H2-06: the destination\'s pending credit is shipped to its standby right after phase 1', async t => {
  const h = harness(); cleanup(t, h);
  await h.invoke();
  const shipped = h.replicaCalls.map(c => `${c.ch}:${c.why}`);
  assert.ok(shipped.includes('8:pending inter-channel credit'), shipped.join(', '));
  assert.ok(shipped.indexOf('8:pending inter-channel credit') <= shipped.indexOf('7:inter-channel debit'));
  // A crash-resumed send ships it too.
  const r = harness(); cleanup(t, r);
  r.signedButNotAdmitted();
  await r.invoke();
  assert.ok(r.replicaCalls.some(c => c.ch === 8 && c.why === 'pending inter-channel credit'));
});

test('H2-06: an applied credit whose handoff outlived a crash is finished, not reported package_missing, after a later credit', async t => {
  const h = harness(); cleanup(t, h);
  await h.invoke();
  await h.invoke(h.bodyFor('after-2', TX2));
  // T1: the signer applied it (package removed) and the host died before the handoff was removed.
  const handoff1 = h.readJson(h.handoffPath(TX));
  h.writeJson(h.handoffPath(TX), { ...handoff1, importStartedAt: Date.now() });
  fs.rmSync(h.packagePath(TX));
  // T2 is imported afterwards: the one-entry recovery sidecar now names T2.
  h.cliMock.posted = true;
  const results = (await h.receive()).body.results;
  assert.deepEqual(results.map(x => [x.txHash, x.status]).sort(), [[TX, 'imported'], [TX2, 'imported']].sort());
  assert.deepEqual(h.lib.pendingInterCredits(8), []);
});

test('H2-06: a package removed by hand after a refused attempt is still reported package_missing', async t => {
  const h = harness(); cleanup(t, h);
  await h.invoke(); // its own attempt found the block not posted (exit 3): no attempt is open
  assert.equal(h.readJson(h.handoffPath(TX)).importStartedAt, null);
  fs.rmSync(h.packagePath(TX));
  const results = (await h.receive()).body.results;
  assert.deepEqual(results.map(x => x.status), ['package_missing']);
  assert.ok(fs.existsSync(h.handoffPath(TX)));
});

// ── subjective finality (owner decision 2026-12-19, FIX_R2 "for JS") ───────────────────────────
test('the import shows the destination\'s signer this host\'s publication directories', async t => {
  const h = harness(); cleanup(t, h);
  h.cliMock.validityDirs = ['/da/wallet-validity-0xaa', '/da/wallet-validity-0xbb'];
  await h.invoke();
  assert.deepEqual(h.calls.creditArgs.slice(2), ['--source-validity=/da/wallet-validity-0xaa', '--source-validity=/da/wallet-validity-0xbb']);
  // None here (a source published by another host): the command runs without the flag.
  h.cliMock.validityDirs = [];
  await h.receive();
  assert.equal(h.calls.creditArgs.length, 2);
});

test('exit 3 is retried later whatever its cause; the cause is kept, and an unreadable L1 is an ERROR', async t => {
  const h = harness(); cleanup(t, h);
  h.writeJson(h.wc(7, 'cli_state.json'), {}); // the source is served here
  const errors = [];
  const original = console.error; console.error = (line) => errors.push(String(line));
  t.after(() => { console.error = original; });
  h.cliMock.pendingCause = 'source_not_final';
  await h.invoke();
  let [result] = (await h.receive()).body.results;
  assert.deepEqual([result.status, result.cause, result.reason], ['awaiting_post', 'source_not_final', 'why source_not_final']);
  assert.equal(h.readJson(h.handoffPath(TX)).lastCause, 'source_not_final');
  assert.ok(h.publishCalls.some(p => p.ch === 7 && /waits for this block/.test(p.why)), 'the source\'s publication (post, then finalize) is started');
  assert.equal(errors.some(line => /ERROR/.test(line)), false);
  h.cliMock.pendingCause = 'l1_unreadable';
  [result] = (await h.receive()).body.results;
  assert.deepEqual([result.status, result.cause], ['awaiting_post', 'l1_unreadable']);
  assert.ok(errors.some(line => /\[inter\] ERROR channel 8: credit 0xab.*cannot read L1.*why l1_unreadable/.test(line)), errors.join('|'));
  assert.ok(fs.existsSync(h.packagePath(TX)) && fs.existsSync(h.handoffPath(TX)), 'nothing is dropped');
  h.cliMock.pendingCause = null; h.cliMock.posted = true;
  assert.deepEqual((await h.receive()).body.results.map(x => x.status), ['imported']);
});
