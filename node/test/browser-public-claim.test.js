'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const vm = require('vm');
const { keccak256 } = require('ethers');

const {
  MANAGER_INTERFACE,
  NULLIFIER_PAYOUT_FUNCTION,
  SUBMIT_WITHDRAWAL_CLAIM_SELECTOR,
  BrowserClaimCoordinator,
  browserClaimOperationId,
  validateExactTransaction,
} = require('../browser-claim');
const {
  acquireClaimJournalLock,
  installBrowserClaimRoutes,
} = require('../../hosting/wallet/browser-claim-routes');

const MANAGER = '0x4444444444444444444444444444444444444444';
const ROLLUP = '0x5555555555555555555555555555555555555555';
const VERIFIER = '0x6666666666666666666666666666666666666666';
const MATERIALIZER = '0x7777777777777777777777777777777777777777';
const OTHER_MATERIALIZER = '0x8888888888888888888888888888888888888888';
const RECIPIENT = '0x0000000100000002000000030000000400000005';
const HASH100 = `0x${'10'.repeat(32)}`;
const HASH90 = `0x${'09'.repeat(32)}`;

function fixtureArtifact() {
  const descriptor = JSON.parse(fs.readFileSync(path.join(__dirname, '../../contracts/test/data/withdrawal_claim.json')));
  const mleProof = JSON.parse(fs.readFileSync(path.join(__dirname, '../../contracts/test/data/withdrawal_claim_mle.json')));
  return {
    descriptor,
    artifact: {
      claim: {
        closeIntentDigest: descriptor.close_intent_digest,
        memberPkG: descriptor.member_pk_g,
        recipient: descriptor.recipient,
        userAmountDigest: descriptor.user_amount_digest,
        amount: String(descriptor.amount),
        tokenSlot: descriptor.token_slot,
        tokenIndex: descriptor.token_index,
        withdrawalNullifier: descriptor.withdrawal_nullifier,
      },
      mleProof,
    },
  };
}

function staticMethod(implementation = async () => true) {
  const fn = async (...args) => implementation(...args);
  fn.staticCall = async (...args) => implementation(...args);
  return fn;
}

function acceptedLog(claim, transactionHash = `0x${'aa'.repeat(32)}`) {
  const encoded = MANAGER_INTERFACE.encodeEventLog(
    MANAGER_INTERFACE.getEvent('WithdrawalClaimAccepted'),
    [
      claim.closeIntentDigest, claim.withdrawalNullifier, claim.memberPkG,
      claim.recipient, claim.amount, claim.tokenIndex,
    ],
  );
  return {
    address: MANAGER, topics: encoded.topics, data: encoded.data,
    transactionHash, blockNumber: 90, blockHash: HASH90,
  };
}

function payoutLog(claim, amount, transactionHash = `0x${'bb'.repeat(32)}`) {
  const encoded = MANAGER_INTERFACE.encodeEventLog(
    MANAGER_INTERFACE.getEvent('WithdrawalClaimed(bytes32,address,uint32,uint256)'),
    [claim.withdrawalNullifier, claim.recipient, claim.tokenIndex, amount],
  );
  return {
    address: MANAGER, topics: encoded.topics, data: encoded.data,
    transactionHash, blockNumber: 90, blockHash: HASH90,
  };
}

function fakeEnvironment() {
  const { descriptor, artifact } = fixtureArtifact();
  const state = {
    used: false,
    logs: [],
    credit: BigInt(descriptor.amount),
    received: BigInt(descriptor.amount) * 10n,
    paid: 0n,
    payout: {
      recipient: descriptor.recipient,
      tokenIndex: descriptor.token_index,
      amount: BigInt(descriptor.amount),
    },
    transactions: new Map(),
    receipts: new Map(),
    nullifierStaticCalls: [],
    usedReads: [],
    payoutReads: [],
  };
  const submitWithdrawalClaim = staticMethod();
  const manager = {
    async channelId() { return descriptor.channel_id; },
    async channelStatus() { return 2; },
    async registry() { return ROLLUP; },
    async verifier() { return VERIFIER; },
    async finalizedCloseIntentDigest() { return descriptor.close_intent_digest; },
    async finalizedChannelStateDigest() { return `0x${'77'.repeat(32)}`; },
    async finalizedBalanceStateH1() { return descriptor.final_balance_state_h1; },
    async finalizedTokenCount() { return 1; },
    async finalizedTokenRegistry() { return descriptor.token_index; },
    async usedWithdrawalNullifiers(_nullifier, options = {}) {
      state.usedReads.push(options.blockTag ?? null);
      return state.used;
    },
    async withdrawalCredits() { return state.credit; },
    async withdrawalPayouts(_nullifier, options = {}) {
      state.payoutReads.push(options.blockTag ?? null);
      return { ...state.payout, 0: state.payout.recipient, 1: state.payout.tokenIndex, 2: state.payout.amount };
    },
    async receivedChannelFunds() { return state.received; },
    async totalCreditedOut() { return state.paid; },
    getFunction(selector) {
      if (selector === SUBMIT_WITHDRAWAL_CLAIM_SELECTOR) {
        return submitWithdrawalClaim;
      }
      throw new Error(`unexpected manager function ${selector}`);
    },
    [NULLIFIER_PAYOUT_FUNCTION]: staticMethod(async (...args) => {
      state.nullifierStaticCalls.push(String(args[0]).toLowerCase());
      return state.payout.amount;
    }),
  };
  const provider = {
    async getNetwork() { return { chainId: 31337n }; },
    async getBlock(tag) {
      if (tag === 'latest' || tag === 'finalized' || Number(tag) === 100) return { number: 100, hash: HASH100 };
      if (Number(tag) === 90) return { number: 90, hash: HASH90 };
      return null;
    },
    async getLogs() { return state.logs; },
    async getTransaction(hash) { return state.transactions.get(String(hash).toLowerCase()) || null; },
    async getTransactionReceipt(hash) { return state.receipts.get(String(hash).toLowerCase()) || null; },
  };
  const authority = {
    chainId: 31337,
    channelId: descriptor.channel_id,
    manager: MANAGER,
    rollup: ROLLUP,
    verifier: VERIFIER,
    closeFundingMaterializer: MATERIALIZER,
    startBlock: 0,
  };
  const coordinator = new BrowserClaimCoordinator({ authority, provider, contractFactory: () => manager });
  return { artifact, descriptor, authority, coordinator, manager, provider, state };
}

function installAccepted(env, claim, {
  transactionHash = `0x${'aa'.repeat(32)}`,
  target = MANAGER,
  extraLogs = [],
} = {}) {
  const exact = acceptedLog(claim, transactionHash);
  env.state.transactions.set(transactionHash, {
    hash: transactionHash,
    to: target,
    from: RECIPIENT,
    data: '0x1234',
    value: 0n,
  });
  env.state.receipts.set(transactionHash, {
    hash: transactionHash,
    status: 1,
    blockNumber: 90,
    blockHash: HASH90,
    logs: [...extraLogs, exact],
  });
  return exact;
}

test('browser claim preparation binds fixture PIs to one durable deployment and exact calldata', async () => {
  const env = fakeEnvironment();
  const prepared = await env.coordinator.prepare(env.artifact, env.descriptor.token_slot);
  assert.equal(prepared.status, 'prepared');
  assert.equal(prepared.claim.recipient, RECIPIENT.toLowerCase());
  assert.equal(prepared.claim.tokenIndex, env.descriptor.token_index);
  assert.equal(prepared.operationId, browserClaimOperationId(env.authority, env.descriptor.withdrawal_nullifier));
  assert.notEqual(prepared.operationId, browserClaimOperationId(
    { ...env.authority, closeFundingMaterializer: OTHER_MATERIALIZER },
    env.descriptor.withdrawal_nullifier,
  ));
  assert.equal(prepared.transaction.to, MANAGER.toLowerCase());
  assert.equal(prepared.mleAbiVersion, 2);
  assert.equal(prepared.submitWithdrawalClaimSelector, SUBMIT_WITHDRAWAL_CLAIM_SELECTOR);
  assert.equal(prepared.transaction.data.slice(0, 10), SUBMIT_WITHDRAWAL_CLAIM_SELECTOR);

  const redirected = structuredClone(env.artifact);
  redirected.claim.recipient = '0x1111111111111111111111111111111111111111';
  await assert.rejects(
    () => env.coordinator.prepare(redirected, env.descriptor.token_slot),
    /recipient mismatch/,
  );
});

test('manager reads reject a same-height durable fork switch', async () => {
  const env = fakeEnvironment();
  const replacement = `0x${'ef'.repeat(32)}`;
  let durableReads = 0;
  const originalGetBlock = env.provider.getBlock.bind(env.provider);
  env.provider.getBlock = async (tag) => {
    if (tag === 'latest' || tag === 'finalized') {
      durableReads += 1;
      return { number: 100, hash: durableReads === 1 ? HASH100 : replacement };
    }
    return originalGetBlock(tag);
  };
  await assert.rejects(
    () => env.coordinator.readContext(),
    /changed durable chain head/,
  );
});

test('browser payout is nullifier-scoped even when another aggregate claim credit coexists', async () => {
  const env = fakeEnvironment();
  const prepared = await env.coordinator.prepare(env.artifact, env.descriptor.token_slot);
  env.state.used = true;
  env.state.logs = [installAccepted(env, prepared.claim)];
  env.state.credit = BigInt(prepared.claim.amount) + 17n; // another accepted slot, same recipient/token

  const next = await env.coordinator.nextPayout(prepared);
  assert.equal(next.kind, 'payout');
  assert.equal(next.amount, prepared.claim.amount);
  const decoded = MANAGER_INTERFACE.decodeFunctionData(NULLIFIER_PAYOUT_FUNCTION, next.transaction.data);
  assert.equal(String(decoded.withdrawalNullifier).toLowerCase(), prepared.claim.withdrawalNullifier);
  assert.deepEqual(env.state.nullifierStaticCalls, [prepared.claim.withdrawalNullifier]);
  assert.equal(MANAGER_INTERFACE.getFunction(NULLIFIER_PAYOUT_FUNCTION).selector, '0xc7cf9d48');
  assert.equal(MANAGER_INTERFACE.getFunction('claimWithdrawalCredit(uint32,uint256)'), null);
});

test('an acceptance under another memberPkG is still this claim (the proof leaves memberPkG free)', async () => {
  const env = fakeEnvironment();
  const prepared = await env.coordinator.prepare(env.artifact, env.descriptor.token_slot);
  env.state.used = true;
  env.state.logs = [installAccepted(env, { ...prepared.claim, memberPkG: `0x${'5a'.repeat(32)}` })];
  const durable = (await env.coordinator.readContext()).durable;
  const accepted = await env.coordinator.findAccepted(prepared.claim, durable);
  assert.equal(accepted.txHash, `0x${'aa'.repeat(32)}`);
  assert.equal((await env.coordinator.nextPayout(prepared)).kind, 'payout');
  // The proof-bound fields still identify it.
  env.state.logs = [installAccepted(env, { ...prepared.claim, amount: String(BigInt(prepared.claim.amount) + 1n) })];
  await assert.rejects(() => env.coordinator.findAccepted(prepared.claim, durable), /no unique exact finalized acceptance/);
});

test('finalized payout reconciliation requires recipient signer, exact calldata, manager event and amount', async () => {
  const env = fakeEnvironment();
  const prepared = await env.coordinator.prepare(env.artifact, env.descriptor.token_slot);
  env.state.used = true;
  env.state.logs = [installAccepted(env, prepared.claim)];
  const next = await env.coordinator.nextPayout(prepared);
  const action = { ...next, data: next.transaction.data };
  const txHash = `0x${'bb'.repeat(32)}`;
  env.state.transactions.set(txHash, {
    hash: txHash, to: MANAGER, from: RECIPIENT, data: action.transaction.data, value: 0n,
  });
  env.state.receipts.set(txHash, {
    hash: txHash, status: 1, blockNumber: 90, blockHash: HASH90,
    logs: [payoutLog(prepared.claim, prepared.claim.amount)],
  });
  env.state.payout.amount = 0n; // the nullifier-scoped record was consumed by this transaction
  const paid = await env.coordinator.reconcileAction(prepared, action, txHash);
  assert.equal(paid.status, 'paid');
  assert.equal(paid.amount, prepared.claim.amount);

  env.state.transactions.get(txHash).from = '0x1111111111111111111111111111111111111111';
  await assert.rejects(
    () => env.coordinator.reconcileAction(prepared, action, txHash),
    /leaf-bound recipient/,
  );
  env.state.transactions.get(txHash).from = RECIPIENT;
  env.state.receipts.get(txHash).hash = `0x${'cc'.repeat(32)}`;
  await assert.rejects(
    () => env.coordinator.reconcileAction(prepared, action, txHash),
    /receipt for a different transaction hash/,
  );
  env.state.receipts.get(txHash).hash = txHash;
  env.state.receipts.get(txHash).logs[0].transactionHash = `0x${'cc'.repeat(32)}`;
  await assert.rejects(
    () => env.coordinator.reconcileAction(prepared, action, txHash),
    /not bound to the reconciled receipt/,
  );
  env.state.receipts.get(txHash).logs[0].transactionHash = txHash;
  env.state.receipts.get(txHash).logs[0].address = ROLLUP;
  await assert.rejects(
    () => env.coordinator.reconcileAction(prepared, action, txHash),
    /exactly one matching WithdrawalClaimed/,
  );
});

test('fresh relay recognizes an already-paid claim only from its exact nullifier getter/event', async () => {
  const env = fakeEnvironment();
  const prepared = await env.coordinator.prepare(env.artifact, env.descriptor.token_slot);
  env.state.used = true;
  env.state.payout.amount = 0n;
  const accepted = installAccepted(env, prepared.claim);
  const payoutHash = `0x${'bb'.repeat(32)}`;
  const payout = payoutLog(prepared.claim, prepared.claim.amount, payoutHash);
  const payoutData = MANAGER_INTERFACE.encodeFunctionData(
    NULLIFIER_PAYOUT_FUNCTION,
    [prepared.claim.withdrawalNullifier],
  );
  env.state.transactions.set(payoutHash, {
    hash: payoutHash, to: MANAGER, from: RECIPIENT, data: payoutData, value: 0n,
  });
  env.state.receipts.set(payoutHash, {
    hash: payoutHash, status: 1, blockNumber: 90, blockHash: HASH90, logs: [payout],
  });
  env.state.logs = [accepted, payout];
  const next = await env.coordinator.nextPayout(prepared);
  assert.equal(next.status, 'paid');
  assert.equal(next.payout.withdrawalNullifier, prepared.claim.withdrawalNullifier);
  assert.equal(next.payout.amount, prepared.claim.amount);

  env.state.logs = [accepted];
  await assert.rejects(
    () => env.coordinator.nextPayout(prepared),
    /no live nullifier-scoped payout and no finalized payout event/,
  );
});

test('journaled paid state is revalidated against the current exact receipt and event', async () => {
  const env = fakeEnvironment();
  const prepared = await env.coordinator.prepare(env.artifact, env.descriptor.token_slot);
  env.state.used = true;
  env.state.payout.amount = 0n;
  const accepted = installAccepted(env, prepared.claim);
  const payoutHash = `0x${'bb'.repeat(32)}`;
  const payout = payoutLog(prepared.claim, prepared.claim.amount, payoutHash);
  const payoutData = MANAGER_INTERFACE.encodeFunctionData(
    NULLIFIER_PAYOUT_FUNCTION,
    [prepared.claim.withdrawalNullifier],
  );
  env.state.transactions.set(payoutHash, {
    hash: payoutHash, to: MANAGER, from: RECIPIENT, data: payoutData, value: 0n,
  });
  env.state.receipts.set(payoutHash, {
    hash: payoutHash, status: 1, blockNumber: 90, blockHash: HASH90, logs: [payout],
  });
  env.state.logs = [accepted, payout];
  const current = await env.coordinator.findPayout(prepared.claim, await env.coordinator.durableBlock());
  const paid = { ...prepared, status: 'paid', payout: current };
  assert.deepEqual(await env.coordinator.revalidatePaid(paid), current);

  env.state.logs = [accepted];
  await assert.rejects(
    () => env.coordinator.revalidatePaid(paid),
    /absent from the durable chain/,
  );
});

test('reverted exact submit adopts one finalized wrapper execution and still validates the local body', async () => {
  const env = fakeEnvironment();
  const prepared = await env.coordinator.prepare(env.artifact, env.descriptor.token_slot);
  const localHash = `0x${'c1'.repeat(32)}`;
  env.state.transactions.set(localHash, {
    hash: localHash,
    to: MANAGER,
    from: RECIPIENT,
    data: prepared.transaction.data,
    value: 0n,
  });
  env.state.receipts.set(localHash, {
    hash: localHash, status: 0, blockNumber: 90, blockHash: HASH90, logs: [],
  });

  env.state.used = true;
  const externalHash = `0x${'c2'.repeat(32)}`;
  const unrelatedClaim = {
    ...prepared.claim,
    amount: (BigInt(prepared.claim.amount) + 1n).toString(),
  };
  const unrelated = acceptedLog(unrelatedClaim, externalHash);
  const exact = installAccepted(env, prepared.claim, {
    transactionHash: externalHash,
    target: ROLLUP,
    extraLogs: [unrelated],
  });
  env.state.logs = [unrelated, exact];

  env.state.transactions.get(localHash).data = '0xdead';
  await assert.rejects(
    () => env.coordinator.reconcileSubmission(prepared, localHash),
    /calldata hash differs/,
  );
  env.state.transactions.get(localHash).data = prepared.transaction.data;

  const adopted = await env.coordinator.reconcileSubmission(prepared, localHash);
  assert.equal(adopted.status, 'accepted');
  assert.equal(adopted.txHash, externalHash);
  assert.equal(adopted.blockHash, HASH90);
  assert.ok(env.state.usedReads.includes(90), 'nullifier must be read at the event receipt block');
  assert.ok(env.state.payoutReads.includes(90), 'claim economics must be read at the event receipt block');
});

test('reverted exact payout adopts one finalized wrapper execution with exact economics', async () => {
  const env = fakeEnvironment();
  const prepared = await env.coordinator.prepare(env.artifact, env.descriptor.token_slot);
  env.state.used = true;
  const accepted = installAccepted(env, prepared.claim);
  env.state.logs = [accepted];
  const next = await env.coordinator.nextPayout(prepared);
  const action = { ...next, data: next.transaction.data };
  const localHash = `0x${'c3'.repeat(32)}`;
  env.state.transactions.set(localHash, {
    hash: localHash,
    to: MANAGER,
    from: RECIPIENT,
    data: action.data,
    value: 0n,
  });
  env.state.receipts.set(localHash, {
    hash: localHash, status: 0, blockNumber: 90, blockHash: HASH90, logs: [],
  });

  const wrongAction = { ...action, amount: (BigInt(action.amount) + 1n).toString() };
  await assert.rejects(
    () => env.coordinator.reconcileAction(prepared, wrongAction, localHash),
    /action amount differs/,
  );

  env.state.payout.amount = 0n;
  const externalHash = `0x${'c4'.repeat(32)}`;
  const unrelatedClaim = {
    ...prepared.claim,
    amount: (BigInt(prepared.claim.amount) + 1n).toString(),
  };
  const unrelated = payoutLog(unrelatedClaim, unrelatedClaim.amount, externalHash);
  const exact = payoutLog(prepared.claim, prepared.claim.amount, externalHash);
  env.state.transactions.set(externalHash, {
    hash: externalHash,
    to: ROLLUP,
    from: RECIPIENT,
    data: '0xdeadbeef',
    value: 0n,
  });
  env.state.receipts.set(externalHash, {
    hash: externalHash,
    status: 1,
    blockNumber: 90,
    blockHash: HASH90,
    logs: [unrelated, exact],
  });
  env.state.logs = [accepted, unrelated, exact];

  const adopted = await env.coordinator.reconcileAction(prepared, action, localHash);
  assert.equal(adopted.status, 'paid');
  assert.equal(adopted.txHash, externalHash);
  assert.equal(adopted.amount, prepared.claim.amount);
  assert.ok(env.state.usedReads.includes(90));
  assert.ok(env.state.payoutReads.includes(90));
});

test('semantic adoption rejects duplicate exact events, receipt stitching, and receipt-block getter stitching', async () => {
  const duplicate = fakeEnvironment();
  const duplicatePrepared = await duplicate.coordinator.prepare(
    duplicate.artifact, duplicate.descriptor.token_slot,
  );
  duplicate.state.used = true;
  const duplicateHash = `0x${'c5'.repeat(32)}`;
  const duplicateLog = acceptedLog(duplicatePrepared.claim, duplicateHash);
  const exact = installAccepted(duplicate, duplicatePrepared.claim, {
    transactionHash: duplicateHash,
    target: ROLLUP,
    extraLogs: [duplicateLog],
  });
  duplicate.state.logs = [exact];
  await assert.rejects(
    async () => duplicate.coordinator.findAccepted(
      duplicatePrepared.claim, await duplicate.coordinator.durableBlock(),
    ),
    /exactly one matching WithdrawalClaimAccepted/,
  );

  const duplicatePayout = fakeEnvironment();
  const duplicatePayoutPrepared = await duplicatePayout.coordinator.prepare(
    duplicatePayout.artifact, duplicatePayout.descriptor.token_slot,
  );
  duplicatePayout.state.used = true;
  duplicatePayout.state.payout.amount = 0n;
  const payoutHash = `0x${'c7'.repeat(32)}`;
  const payout = payoutLog(
    duplicatePayoutPrepared.claim, duplicatePayoutPrepared.claim.amount, payoutHash,
  );
  duplicatePayout.state.transactions.set(payoutHash, {
    hash: payoutHash, to: ROLLUP, from: RECIPIENT, data: '0xbeef', value: 0n,
  });
  duplicatePayout.state.receipts.set(payoutHash, {
    hash: payoutHash, status: 1, blockNumber: 90, blockHash: HASH90,
    logs: [payout, structuredClone(payout)],
  });
  duplicatePayout.state.logs = [payout];
  await assert.rejects(
    async () => duplicatePayout.coordinator.findPayout(
      duplicatePayoutPrepared.claim, await duplicatePayout.coordinator.durableBlock(),
    ),
    /exactly one matching WithdrawalClaimed/,
  );

  const stitched = fakeEnvironment();
  const stitchedPrepared = await stitched.coordinator.prepare(
    stitched.artifact, stitched.descriptor.token_slot,
  );
  stitched.state.used = true;
  const stitchedHash = `0x${'c6'.repeat(32)}`;
  const stitchedExact = installAccepted(stitched, stitchedPrepared.claim, {
    transactionHash: stitchedHash,
    target: ROLLUP,
  });
  stitched.state.logs = [stitchedExact];
  const stableReceipt = structuredClone(stitched.state.receipts.get(stitchedHash));
  let receiptReads = 0;
  stitched.provider.getTransactionReceipt = async (hash) => {
    if (String(hash).toLowerCase() !== stitchedHash) return null;
    receiptReads += 1;
    if (receiptReads === 1) return structuredClone(stableReceipt);
    return { ...structuredClone(stableReceipt), logs: [] };
  };
  await assert.rejects(
    async () => stitched.coordinator.findAccepted(
      stitchedPrepared.claim, await stitched.coordinator.durableBlock(),
    ),
    /evidence changed during finalized reconciliation/,
  );

  const getterStitched = fakeEnvironment();
  const getterPrepared = await getterStitched.coordinator.prepare(
    getterStitched.artifact, getterStitched.descriptor.token_slot,
  );
  getterStitched.state.used = true;
  const getterExact = installAccepted(getterStitched, getterPrepared.claim, { target: ROLLUP });
  getterStitched.state.logs = [getterExact];
  getterStitched.manager.usedWithdrawalNullifiers = async (_nullifier, { blockTag }) => (
    Number(blockTag) === 100
  );
  await assert.rejects(
    async () => getterStitched.coordinator.findAccepted(
      getterPrepared.claim, await getterStitched.coordinator.durableBlock(),
    ),
    /receipt block did not consume the exact withdrawal nullifier/,
  );
});

test('semantic adoption rejects a same-height finalized-head replacement', async () => {
  const env = fakeEnvironment();
  const prepared = await env.coordinator.prepare(env.artifact, env.descriptor.token_slot);
  env.state.used = true;
  env.state.logs = [installAccepted(env, prepared.claim, { target: ROLLUP })];
  const durable = await env.coordinator.durableBlock();
  const replacement = `0x${'ef'.repeat(32)}`;
  const originalGetBlock = env.provider.getBlock.bind(env.provider);
  env.provider.getBlock = async (tag) => {
    if (tag === 'latest' || tag === 'finalized') return { number: 100, hash: replacement };
    return originalGetBlock(tag);
  };
  await assert.rejects(
    () => env.coordinator.findAccepted(prepared.claim, durable),
    /crossed a changed durable chain head/,
  );
});

test('semantic adoption never accepts mismatched amount, nullifier, or recipient', async () => {
  for (const [label, mutate] of [
    ['amount', (claim) => ({ ...claim, amount: (BigInt(claim.amount) + 1n).toString() })],
    ['nullifier', (claim) => ({ ...claim, withdrawalNullifier: `0x${'fe'.repeat(32)}` })],
    ['recipient', (claim) => ({ ...claim, recipient: ROLLUP })],
  ]) {
    const submitEnv = fakeEnvironment();
    const submitPrepared = await submitEnv.coordinator.prepare(
      submitEnv.artifact, submitEnv.descriptor.token_slot,
    );
    submitEnv.state.used = true;
    const wrongSubmit = mutate(submitPrepared.claim);
    submitEnv.state.logs = [acceptedLog(wrongSubmit)];
    await assert.rejects(
      async () => submitEnv.coordinator.findAccepted(
        submitPrepared.claim, await submitEnv.coordinator.durableBlock(),
      ),
      /no unique exact finalized acceptance event/,
      `submit ${label} substitution`,
    );

    const payoutEnv = fakeEnvironment();
    const payoutPrepared = await payoutEnv.coordinator.prepare(
      payoutEnv.artifact, payoutEnv.descriptor.token_slot,
    );
    payoutEnv.state.used = true;
    payoutEnv.state.payout.amount = 0n;
    const wrongPayout = mutate(payoutPrepared.claim);
    payoutEnv.state.logs = [payoutLog(wrongPayout, wrongPayout.amount)];
    assert.equal(
      await payoutEnv.coordinator.findPayout(
        payoutPrepared.claim, await payoutEnv.coordinator.durableBlock(),
      ),
      null,
      `payout ${label} substitution`,
    );
  }
});

test('exact transaction validator rejects target, data, value and signer substitutions', () => {
  const expected = { to: MANAGER, data: '0x1234', value: '0x0' };
  assert.equal(validateExactTransaction({ ...expected, from: RECIPIENT }, expected, RECIPIENT), true);
  assert.throws(() => validateExactTransaction({ ...expected, to: ROLLUP, from: RECIPIENT }, expected, RECIPIENT), /different manager/);
  assert.throws(() => validateExactTransaction({ ...expected, data: '0x5678', from: RECIPIENT }, expected, RECIPIENT), /calldata differs/);
  assert.throws(() => validateExactTransaction({ ...expected, value: 1n, from: RECIPIENT }, expected, RECIPIENT), /unexpected value/);
  assert.throws(() => validateExactTransaction({ ...expected, from: ROLLUP }, expected, RECIPIENT), /leaf-bound recipient/);
});

test('a reverted receipt does not release the retry fence before it is durable', async () => {
  const env = fakeEnvironment();
  const txHash = `0x${'dd'.repeat(32)}`;
  env.state.transactions.set(txHash, {
    hash: txHash, to: MANAGER, from: RECIPIENT, data: '0x1234', value: 0n,
  });
  env.state.receipts.set(txHash, {
    hash: txHash, status: 0, blockNumber: 101, blockHash: `0x${'11'.repeat(32)}`, logs: [],
  });
  assert.equal((await env.coordinator.finalizedReceipt(txHash)).status, 'mined');

  env.state.receipts.set(txHash, {
    hash: txHash, status: 0, blockNumber: 90, blockHash: HASH90, logs: [],
  });
  assert.equal((await env.coordinator.finalizedReceipt(txHash)).status, 'failed');
});

test('event scans never ask an RPC for more than the log span in one call', async () => {
  const { getLogsInSpans } = require('../browser-claim');
  const asked = [];
  const logs = await getLogsInSpans({
    async getLogs(filter) { asked.push([filter.fromBlock, filter.toBlock, filter.address]); return [filter.fromBlock]; },
  }, { address: MANAGER, topics: [], fromBlock: 7519, toBlock: 9631 });
  assert.deepEqual(asked, [[7519, 8518, MANAGER], [8519, 9518, MANAGER], [9519, 9631, MANAGER]]);
  assert.deepEqual(logs, [7519, 8519, 9519]);
});

function fakeApp() {
  const routes = new Map();
  return {
    routes,
    get(pathname, handler) { routes.set(`GET ${pathname}`, handler); },
    post(pathname, handler) { routes.set(`POST ${pathname}`, handler); },
  };
}

function fakeResponse() {
  return {
    statusCode: 200,
    body: null,
    status(value) { this.statusCode = value; return this; },
    json(value) { this.body = value; return this; },
  };
}

test('relay rejects caller authority and journals an idempotent proof handoff atomically', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'intmax-browser-claim-'));
  try {
    fs.writeFileSync(path.join(directory, 'settlement.json'), JSON.stringify({
      manager: MANAGER,
      rollup: ROLLUP,
      verifier: VERIFIER,
      close_funding_materializer: MATERIALIZER,
    }));
    const app = fakeApp();
    const operationId = `0x${'ab'.repeat(32)}`;
    const prepared = {
      schemaVersion: 1, operationId,
      authority: {
        chainId: 31337,
        channelId: 7,
        manager: MANAGER.toLowerCase(),
        rollup: ROLLUP.toLowerCase(),
        verifier: VERIFIER.toLowerCase(),
        closeFundingMaterializer: MATERIALIZER.toLowerCase(),
        startBlock: 0,
      },
      mleAbiVersion: 2,
      submitWithdrawalClaimSelector: SUBMIT_WITHDRAWAL_CLAIM_SELECTOR,
      claim: {
        closeIntentDigest: `0x${'01'.repeat(32)}`, memberPkG: `0x${'02'.repeat(32)}`,
        recipient: RECIPIENT.toLowerCase(), userAmountDigest: `0x${'08'.repeat(32)}`,
        amount: '9', tokenSlot: 0, tokenIndex: 0,
        withdrawalNullifier: `0x${'03'.repeat(32)}`,
      },
      finalized: {}, durable: { number: 1, hash: HASH100, source: 'latest' },
      submitDataHash: `0x${'04'.repeat(32)}`, status: 'prepared',
      transaction: { to: MANAGER.toLowerCase(), data: '0x1234', value: '0x0' },
    };
    let prepareCalls = 0;
    let submissionResult = null;
    let actionResult = null;
    installBrowserClaimRoutes(app, {
      reqChannel: () => 7,
      wc: (_ch, name) => path.join(directory, name),
      rollupOf: () => ROLLUP,
      cli: async () => JSON.stringify({
        schemaVersion: 1, status: 'active', chainId: 31337, channelId: 7,
        manager: MANAGER, rollup: ROLLUP, verifier: VERIFIER,
        closeFundingMaterializer: MATERIALIZER, activationCheckpoint: null,
      }),
      rpc: 'http://unused',
      coordinatorFactory: () => ({
        async prepare() { prepareCalls += 1; return structuredClone(prepared); },
        async readContext() { return { authority: prepared.authority, finalized: {}, durable: prepared.durable }; },
        async reconcileSubmission() { return structuredClone(submissionResult); },
        async reconcileAction() { return structuredClone(actionResult); },
      }),
    });

    const forbiddenRes = fakeResponse();
    await app.routes.get('POST /api/browser-claim/prepare')(
      { body: { artifact: {}, tokenSlot: 0, manager: ROLLUP } }, forbiddenRes,
    );
    assert.equal(forbiddenRes.statusCode, 400);
    assert.match(forbiddenRes.body.error, /forbidden: manager/);
    assert.equal(prepareCalls, 0);

    const first = fakeResponse();
    await app.routes.get('POST /api/browser-claim/prepare')({ body: { artifact: {}, tokenSlot: 0 } }, first);
    assert.equal(first.statusCode, 200);
    assert.equal(first.body.operationId, operationId);
    const journalFile = path.join(directory, 'browser_claim_journal.json');
    assert.equal(fs.statSync(journalFile).mode & 0o777, 0o600);

    // A regenerated zero-knowledge proof has different proof bytes (and may name another
    // memberPkG, which the proof leaves free) for the same nullifier/claim. While no transaction
    // is bound, the retry gets the calldata of the proof it presented: the wallet signs only the
    // bytes of the proof it holds.
    prepared.transaction.data = '0x5678';
    prepared.submitDataHash = `0x${'09'.repeat(32)}`;
    prepared.claim.memberPkG = `0x${'0f'.repeat(32)}`;
    const second = fakeResponse();
    await app.routes.get('POST /api/browser-claim/prepare')({ body: { artifact: {}, tokenSlot: 0 } }, second);
    assert.equal(second.statusCode, 200);
    assert.equal(second.body.transaction.data, '0x5678');
    assert.equal(second.body.claim.memberPkG, `0x${'0f'.repeat(32)}`);
    let journal = JSON.parse(fs.readFileSync(journalFile, 'utf8'));
    assert.deepEqual(Object.keys(journal.operations), [operationId]);
    assert.equal(journal.operations[operationId].submitDataHash, `0x${'09'.repeat(32)}`);
    // Any proof-bound field that differs is still a collision.
    const collidingAmount = fakeResponse();
    prepared.claim.amount = '10';
    await app.routes.get('POST /api/browser-claim/prepare')({ body: { artifact: {}, tokenSlot: 0 } }, collidingAmount);
    assert.equal(collidingAmount.statusCode, 409);
    prepared.claim.amount = '9';
    assert.equal(
      journal.operations[operationId].authority.closeFundingMaterializer,
      MATERIALIZER.toLowerCase(),
    );

    const losingSubmitHash = `0x${'31'.repeat(32)}`;
    const adoptedSubmitHash = `0x${'32'.repeat(32)}`;
    journal.operations[operationId].status = 'submit-pending';
    journal.operations[operationId].submitTxHash = losingSubmitHash;
    fs.writeFileSync(journalFile, JSON.stringify(journal), { mode: 0o600 });
    prepared.status = 'accepted';
    prepared.accepted = {
      txHash: adoptedSubmitHash, blockNumber: 90, blockHash: HASH90,
    };
    const adoptedDuringPrepare = fakeResponse();
    await app.routes.get('POST /api/browser-claim/prepare')(
      { body: { artifact: {}, tokenSlot: 0 } }, adoptedDuringPrepare,
    );
    assert.equal(adoptedDuringPrepare.statusCode, 200);
    assert.equal(adoptedDuringPrepare.body.submitTxHash, adoptedSubmitHash);

    journal = JSON.parse(fs.readFileSync(journalFile, 'utf8'));
    journal.operations[operationId].status = 'submit-pending';
    journal.operations[operationId].accepted = null;
    journal.operations[operationId].submitTxHash = losingSubmitHash;
    fs.writeFileSync(journalFile, JSON.stringify(journal), { mode: 0o600 });
    submissionResult = {
      status: 'accepted', txHash: adoptedSubmitHash, blockNumber: 90, blockHash: HASH90,
    };
    const submitStatus = fakeResponse();
    await app.routes.get('POST /api/browser-claim/status')(
      { body: { operationId } }, submitStatus,
    );
    assert.equal(submitStatus.statusCode, 200);
    assert.equal(submitStatus.body.status, 'accepted');
    assert.equal(submitStatus.body.submitTxHash, adoptedSubmitHash);
    journal = JSON.parse(fs.readFileSync(journalFile, 'utf8'));
    assert.equal(journal.operations[operationId].submitTxHash, adoptedSubmitHash);

    const losingPayoutHash = `0x${'33'.repeat(32)}`;
    const adoptedPayoutHash = `0x${'34'.repeat(32)}`;
    journal.operations[operationId].status = 'action-pending';
    journal.operations[operationId].action = {
      kind: 'payout', amount: '9', data: '0xcafe', dataHash: `0x${'35'.repeat(32)}`,
      status: 'pending', txHash: losingPayoutHash,
    };
    fs.writeFileSync(journalFile, JSON.stringify(journal), { mode: 0o600 });
    actionResult = {
      status: 'paid', txHash: adoptedPayoutHash, amount: '9', tokenIndex: 0,
      recipient: RECIPIENT.toLowerCase(),
      withdrawalNullifier: journal.operations[operationId].claim.withdrawalNullifier,
      blockNumber: 90, blockHash: HASH90,
    };
    const payoutStatus = fakeResponse();
    await app.routes.get('POST /api/browser-claim/status')(
      { body: { operationId } }, payoutStatus,
    );
    assert.equal(payoutStatus.statusCode, 200);
    assert.equal(payoutStatus.body.status, 'paid');
    assert.equal(payoutStatus.body.action.txHash, adoptedPayoutHash);
    journal = JSON.parse(fs.readFileSync(journalFile, 'utf8'));
    assert.equal(journal.operations[operationId].action.txHash, adoptedPayoutHash);
    assert.equal(journal.operations[operationId].payout.txHash, adoptedPayoutHash);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test('relay proves a delegated claim once, only for the finalized close, and serves the artifact', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'intmax-browser-claim-proof-'));
  try {
    fs.writeFileSync(path.join(directory, 'settlement.json'), JSON.stringify({
      manager: MANAGER, rollup: ROLLUP, verifier: VERIFIER, close_funding_materializer: MATERIALIZER,
    }));
    const finalized = {
      closeIntentDigest: `0x${'01'.repeat(32)}`,
      finalChannelStateDigest: `0x${'02'.repeat(32)}`,
      finalBalanceStateH1: `0x${'03'.repeat(32)}`,
    };
    const app = fakeApp();
    const proved = [];
    let release;
    installBrowserClaimRoutes(app, {
      reqChannel: () => 7,
      wc: (_ch, name) => path.join(directory, name),
      rollupOf: () => ROLLUP,
      cli: async () => JSON.stringify({
        schemaVersion: 1, status: 'active', chainId: 31337, channelId: 7,
        manager: MANAGER, rollup: ROLLUP, verifier: VERIFIER,
        closeFundingMaterializer: MATERIALIZER, activationCheckpoint: null,
      }),
      rpc: 'http://unused',
      coordinatorFactory: () => ({ async readContext() { return { finalized }; } }),
      claimProver: (delegation) => new Promise((resolve, reject) => {
        proved.push(delegation);
        release = () => (delegation.tokenSlot === 1
          ? reject(new Error('nothing to claim'))
          : resolve({ claim: { amount: '9' }, mleProof: {} }));
      }),
    });
    const post = async (route, body) => {
      const res = fakeResponse();
      await app.routes.get(`POST /api/browser-claim/${route}`)({ body }, res);
      return res;
    };
    const settle = () => new Promise((resolve) => setImmediate(resolve));
    const delegation = { format: 1, regevSk: [1, -1], tokenSlot: 0, view: { slot: 4 }, finalized };

    const foreign = await post('delegate-proof', {
      delegation: { ...delegation, finalized: { ...finalized, closeIntentDigest: `0x${'09'.repeat(32)}` } },
    });
    assert.equal(foreign.statusCode, 409);
    assert.match(foreign.body.error, /not this channel's finalized close/);
    assert.equal((await post('delegate-proof', { delegation, manager: MANAGER })).statusCode, 400);
    assert.equal((await post('delegate-proof', { delegation: { ...delegation, view: {} } })).statusCode, 400);
    assert.equal((await post('delegate-proof-status', { jobId: `0x${'00'.repeat(32)}` })).statusCode, 404);

    const started = await post('delegate-proof', { delegation });
    assert.equal(started.statusCode, 200);
    assert.equal(started.body.status, 'proving');
    assert.match(started.body.jobId, /^0x[0-9a-f]{64}$/);
    assert.deepEqual(Object.keys(started.body).sort(), ['jobId', 'status']);
    const failing = await post('delegate-proof', { delegation: { ...delegation, tokenSlot: 1 } });
    await post('delegate-proof', { delegation });
    // One unfinished proof per slot and token: a variant of the same claim does not queue.
    const variant = await post('delegate-proof', { delegation: { ...delegation, regevSk: [1, 1] } });
    assert.equal(variant.statusCode, 409);
    await settle();
    assert.equal(proved.length, 1, 'one proof at a time, and a repeated delegation starts none');
    // A short waiting line: the fifth slot waiting behind the running proof is turned away.
    const waiting = [];
    for (let slot = 10; slot < 16; slot++) {
      waiting.push((await post('delegate-proof', { delegation: { ...delegation, view: { slot } } })).statusCode);
    }
    assert.deepEqual(waiting, [200, 200, 200, 503, 503, 503]);

    release();
    await settle();
    const done = await post('delegate-proof-status', { jobId: started.body.jobId });
    assert.deepEqual(done.body, { jobId: started.body.jobId, status: 'done', artifact: { claim: { amount: '9' }, mleProof: {} } });
    const repeated = await post('delegate-proof', { delegation });
    assert.deepEqual(repeated.body, done.body, 'a repeated delegation is answered with the finished artifact');
    // The finished claim is not proved again, whatever bytes ask for it.
    const again = await post('delegate-proof', { delegation: { ...delegation, regevSk: [1, 1] } });
    assert.deepEqual(again.body, done.body);
    assert.equal(proved.length, 2);
    release();
    await settle();
    const failed = await post('delegate-proof-status', { jobId: failing.body.jobId });
    assert.equal(failed.body.status, 'failed');
    assert.equal(failed.body.error, 'nothing to claim');
    // Junk never evicts a finished artifact: failed jobs make room first.
    for (let i = 0; i < 3; i++) { release(); await settle(); }
    for (let round = 0; round < 12; round++) {
      for (let slot = 100; slot < 104; slot++) {
        await post('delegate-proof', { delegation: { ...delegation, tokenSlot: 1, view: { slot: slot + 10 * round } } });
      }
      for (let i = 0; i < 4; i++) { release(); await settle(); }
    }
    assert.equal((await post('delegate-proof-status', { jobId: started.body.jobId })).body.status, 'done');
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test('browser claim journal mutex excludes a live relay and recovers only a provably dead owner', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'intmax-browser-claim-lock-'));
  const journalFile = path.join(directory, 'browser_claim_journal.json');
  const lockDirectory = `${journalFile}.lock`;
  try {
    const release = acquireClaimJournalLock(journalFile);
    assert.throws(
      () => acquireClaimJournalLock(journalFile),
      /locked by another relay process/,
    );
    release();
    assert.equal(fs.existsSync(lockDirectory), false);

    const exited = spawnSync(process.execPath, ['-e', 'process.exit(0)']);
    assert.equal(exited.status, 0);
    assert.ok(Number.isSafeInteger(exited.pid) && exited.pid > 0);
    fs.mkdirSync(lockDirectory, { mode: 0o700 });
    fs.writeFileSync(path.join(lockDirectory, 'owner.json'), JSON.stringify({
      schemaVersion: 1,
      hostname: os.hostname(),
      pid: exited.pid,
      token: `0x${'ab'.repeat(32)}`,
    }), { mode: 0o600 });

    const releaseAfterCrash = acquireClaimJournalLock(journalFile);
    releaseAfterCrash();
    assert.equal(fs.existsSync(lockDirectory), false);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test('public browser authority requires matching durable runtime code hashes', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'intmax-browser-claim-authority-'));
  const checkpoint = {
    chainId: 1,
    blockNumber: 100,
    blockHash: HASH100,
    parentHash: HASH90,
    source: 'rpcFinalized',
  };
  const runtimeCodeHashes = {
    rollup: `0x${'41'.repeat(32)}`,
    verifier: `0x${'42'.repeat(32)}`,
    manager: `0x${'43'.repeat(32)}`,
    materializer: `0x${'44'.repeat(32)}`,
  };
  const settlementFile = path.join(directory, 'settlement.json');
  try {
    fs.writeFileSync(settlementFile, JSON.stringify({
      manager: MANAGER,
      rollup: ROLLUP,
      verifier: VERIFIER,
      close_funding_materializer: MATERIALIZER,
      activation_checkpoint: checkpoint,
      runtime_code_hashes: runtimeCodeHashes,
    }));
    const installed = installBrowserClaimRoutes(fakeApp(), {
      reqChannel: () => 7,
      wc: (_ch, name) => path.join(directory, name),
      rollupOf: () => ROLLUP,
      cli: async () => JSON.stringify({
        schemaVersion: 1,
        status: 'active',
        chainId: 1,
        channelId: 7,
        manager: MANAGER,
        rollup: ROLLUP,
        verifier: VERIFIER,
        closeFundingMaterializer: MATERIALIZER,
        activationCheckpoint: checkpoint,
        runtimeCodeHashes,
      }),
      rpc: 'http://unused',
      coordinatorFactory: () => ({}),
    });
    const authority = await installed.trustedAuthority(7);
    assert.equal(authority.chainId, 1);
    assert.equal(authority.closeFundingMaterializer, MATERIALIZER);

    fs.writeFileSync(settlementFile, JSON.stringify({
      manager: MANAGER,
      rollup: ROLLUP,
      verifier: VERIFIER,
      close_funding_materializer: OTHER_MATERIALIZER,
      activation_checkpoint: checkpoint,
      runtime_code_hashes: runtimeCodeHashes,
    }));
    await assert.rejects(
      () => installed.trustedAuthority(7),
      /durable ACTIVE settlement authority differs/,
    );

    fs.writeFileSync(settlementFile, JSON.stringify({
      manager: MANAGER,
      rollup: ROLLUP,
      verifier: VERIFIER,
      close_funding_materializer: MATERIALIZER,
      activation_checkpoint: checkpoint,
      runtime_code_hashes: { ...runtimeCodeHashes, materializer: `0x${'99'.repeat(32)}` },
    }));
    await assert.rejects(
      () => installed.trustedAuthority(7),
      /runtime code hashes differ/,
    );
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test('shipped browser gates reject relay recipient/token/manager substitution and UI uses browser-owned claim route', async () => {
  const htmlPath = path.join(__dirname, '../../hosting/wallet/wallet-live.html');
  const html = fs.readFileSync(htmlPath, 'utf8');
  const begin = html.indexOf('// TESTABLE-BEGIN: deposit-ui');
  const end = html.indexOf('// TESTABLE-END: deposit-ui');
  const source = html.slice(begin, end);
  const gates = vm.runInThisContext(
    `(function(){${source}; return {normalizeBrowserClaimContext,validateBrowserClaimPrepared,validateBrowserClaimAction,validateBrowserClaimPinnedRecord};})()`,
    { filename: 'wallet-live.html#browser-claim-gates' },
  );
  const real = fakeEnvironment();
  const context = gates.normalizeBrowserClaimContext({
    schemaVersion: 1,
    ...await real.coordinator.readContext(),
  }, real.descriptor.channel_id);
  assert.throws(
    () => gates.normalizeBrowserClaimContext({
      ...context,
      authority: {
        ...context.authority,
        closeFundingMaterializer: '0x0000000000000000000000000000000000000000',
      },
    }, real.descriptor.channel_id),
    /malformed browser claim closeFundingMaterializer/,
  );
  const artifact = real.artifact;
  const tokenSlot = real.descriptor.token_slot;
  const prepared = await real.coordinator.prepare(artifact, tokenSlot);
  assert.equal(
    gates.validateBrowserClaimPrepared(
      prepared,
      context,
      artifact,
      tokenSlot,
      RECIPIENT,
    ),
    prepared,
  );
  const piByteOffset = 8 + 8 + 4 + 4 * 8;
  const word = (value) => BigInt(value).toString(16).padStart(64, '0');
  const submitData = prepared.transaction.data;
  const changedProofData = `${submitData.slice(0, -2)}${submitData.endsWith('00') ? '01' : '00'}`;
  assert.throws(
    () => gates.validateBrowserClaimPrepared({
      ...prepared,
      transaction: { ...prepared.transaction, data: changedProofData },
    }, context, artifact, tokenSlot, RECIPIENT),
    /exact local compact proof bytes/,
  );
  const mismatchedHumanPi = structuredClone(artifact);
  mismatchedHumanPi.mleProof.proof.publicInputs[0] = `0x${(
    BigInt(mismatchedHumanPi.mleProof.proof.publicInputs[0]) + 1n
  ).toString(16).padStart(16, '0')}`;
  assert.throws(
    () => gates.validateBrowserClaimPrepared(prepared, context, mismatchedHumanPi, tokenSlot, RECIPIENT),
    /full proof disagrees with its exact compact/,
  );
  const mismatchedCompactPi = structuredClone(artifact);
  const compactPiNibble = 2 + piByteOffset * 2;
  mismatchedCompactPi.mleProof.compactProof.bytes = mismatchedCompactPi.mleProof.compactProof.bytes
    .slice(0, compactPiNibble) + '02'
    + mismatchedCompactPi.mleProof.compactProof.bytes.slice(compactPiNibble + 2);
  mismatchedCompactPi.mleProof.compactProof.keccak256 = keccak256(
    mismatchedCompactPi.mleProof.compactProof.bytes,
  );
  assert.throws(
    () => gates.validateBrowserClaimPrepared(prepared, context, mismatchedCompactPi, tokenSlot, RECIPIENT),
    /full proof disagrees with its exact compact/,
  );
  const mismatchedClaimTuple = structuredClone(artifact);
  const mismatchedAmount = (BigInt(artifact.claim.amount) + 1n).toString();
  mismatchedClaimTuple.claim.amount = mismatchedAmount;
  assert.throws(
    () => gates.validateBrowserClaimPrepared(
      { ...prepared, claim: { ...prepared.claim, amount: mismatchedAmount } },
      context,
      mismatchedClaimTuple,
      tokenSlot,
      RECIPIENT,
    ),
    /withdrawal proof changed amount/,
  );
  const oddCompact = structuredClone(artifact);
  oddCompact.mleProof.compactProof.bytes = oddCompact.mleProof.compactProof.bytes.slice(0, -1);
  assert.throws(
    () => gates.validateBrowserClaimPrepared(prepared, context, oddCompact, tokenSlot, RECIPIENT),
    /malformed compact/,
  );
  const uppercaseCompact = structuredClone(artifact);
  uppercaseCompact.mleProof.compactProof.bytes = `0x${uppercaseCompact.mleProof.compactProof.bytes
    .slice(2).toUpperCase()}`;
  assert.throws(
    () => gates.validateBrowserClaimPrepared(prepared, context, uppercaseCompact, tokenSlot, RECIPIENT),
    /malformed compact/,
  );
  const oversizedCompact = structuredClone(artifact);
  oversizedCompact.mleProof.compactProof.bytes = `0x${'00'.repeat(253922)}`;
  oversizedCompact.mleProof.compactProof.byteLength = 253922;
  oversizedCompact.mleProof.compactProof.keccak256 = keccak256(
    oversizedCompact.mleProof.compactProof.bytes,
  );
  assert.throws(
    () => gates.validateBrowserClaimPrepared(prepared, context, oversizedCompact, tokenSlot, RECIPIENT),
    /malformed compact/,
  );
  const unknownCompactField = structuredClone(artifact);
  unknownCompactField.mleProof.compactProof.legacyBytes = unknownCompactField.mleProof.compactProof.bytes;
  assert.throws(
    () => gates.validateBrowserClaimPrepared(prepared, context, unknownCompactField, tokenSlot, RECIPIENT),
    /keys do not match/,
  );
  const unknownFixture = structuredClone(artifact);
  unknownFixture.mleProof.legacyProof = {};
  assert.throws(
    () => gates.validateBrowserClaimPrepared(prepared, context, unknownFixture, tokenSlot, RECIPIENT),
    /keys do not match/,
  );
  assert.throws(
    () => gates.validateBrowserClaimPrepared(
      prepared,
      context,
      { ...artifact, mleProof: { protocolVersion: 1, constituentWidth: 160 } },
      tokenSlot,
      RECIPIENT,
    ),
    /keys do not match/,
  );
  assert.throws(
    () => gates.validateBrowserClaimPrepared({ ...prepared, authority: { ...prepared.authority, manager: ROLLUP } }, context, artifact, tokenSlot, RECIPIENT),
    /changed manager/,
  );
  assert.throws(
    () => gates.validateBrowserClaimPrepared({
      ...prepared,
      authority: { ...prepared.authority, closeFundingMaterializer: OTHER_MATERIALIZER },
    }, context, artifact, tokenSlot, RECIPIENT),
    /changed closeFundingMaterializer/,
  );
  assert.throws(
    () => gates.validateBrowserClaimPrepared({
      ...prepared,
      claim: { ...prepared.claim, tokenIndex: Number(prepared.claim.tokenIndex) + 1 },
    }, context, artifact, tokenSlot, RECIPIENT),
    /wallet WASM field tokenIndex/,
  );
  assert.throws(
    () => gates.validateBrowserClaimPrepared(prepared, context, artifact, tokenSlot, ROLLUP),
    /not the proof-bound claim recipient/,
  );
  const payout = {
    ...prepared,
    status: 'action-ready',
    action: { kind: 'payout', amount: artifact.claim.amount },
    transaction: {
      to: MANAGER,
      value: '0x0',
      data: '0xc7cf9d48' + artifact.claim.withdrawalNullifier.slice(2),
    },
  };
  const pin = {
    operationId: prepared.operationId,
    authority: structuredClone(prepared.authority),
    claim: structuredClone(prepared.claim),
    mleAbiVersion: prepared.mleAbiVersion,
    submitWithdrawalClaimSelector: prepared.submitWithdrawalClaimSelector,
  };
  assert.equal(gates.validateBrowserClaimAction(payout, context, pin), payout);
  assert.throws(
    () => gates.validateBrowserClaimAction({
      ...payout,
      authority: { ...payout.authority, manager: ROLLUP },
      transaction: { ...payout.transaction, to: ROLLUP },
    }, context, pin),
    /changed pinned authority manager/,
  );
  assert.throws(
    () => gates.validateBrowserClaimPinnedRecord({
      ...payout,
      claim: { ...payout.claim, recipient: ROLLUP },
    }, context, pin),
    /changed pinned claim recipient/,
  );
  assert.throws(
    () => gates.validateBrowserClaimAction({ ...payout, transaction: { ...payout.transaction, data: '0x8cc7e172' + word(0) + word(9) } }),
    /exact local encoding/,
  );
  // memberPkG is free in the proof: a relay record that differs only there is the same claim.
  const sibling = { ...payout, claim: { ...payout.claim, memberPkG: `0x${'5a'.repeat(32)}` } };
  assert.equal(gates.validateBrowserClaimPinnedRecord(sibling, context, pin), sibling);
  const acceptedSibling = { ...prepared, status: 'accepted', transaction: undefined, claim: sibling.claim };
  assert.equal(gates.validateBrowserClaimPrepared(acceptedSibling, context, artifact, tokenSlot, RECIPIENT), acceptedSibling);
  assert.throws(
    () => gates.validateBrowserClaimPrepared({
      ...prepared,
      claim: sibling.claim,
      transaction: { ...prepared.transaction, data: submitData.slice(0, 74) + '5a'.repeat(32) + submitData.slice(138) },
    }, context, artifact, tokenSlot, RECIPIENT),
    /calldata changed member key/,
  );
  assert.match(html, /call\('claimDelegation'/);
  assert.doesNotMatch(html, /call\('withdrawalClaim'/);
  assert.match(html, /\/api\/browser-claim\/delegate-proof'/);
  assert.match(html, /\/api\/browser-claim\/prepare/);
  assert.doesNotMatch(html, /api\('\/api\/claim'/);
  const worker = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-worker.js'), 'utf8');
  assert.match(worker, /wasm\.wallet_withdrawal_claim/);
  assert.match(worker, /wasm\.wallet_claim_delegation/);
  assert.match(html, /refusing to replace a different verified snapshot under the same digest/);
  const sendBegin = html.indexOf('async function sendExactBrowserClaimTransaction');
  const sendEnd = html.indexOf('async function reconcileBrowserClaim', sendBegin);
  const sendSource = html.slice(sendBegin, sendEnd);
  assert.ok(sendSource.indexOf("method: 'eth_call'") >= 0);
  assert.ok(sendSource.indexOf("method: 'eth_call'") < sendSource.indexOf("method: 'eth_sendTransaction'"));
  const walletRequests = [];
  const sendGate = vm.runInNewContext(
    `${sendSource}; sendExactBrowserClaimTransaction`,
    {
      ZERO_ADDRESS_20: '0x0000000000000000000000000000000000000000',
      HEX20_RE: /^0x[0-9a-fA-F]{40}$/,
      walletAccount: RECIPIENT,
      walletProvider: {
        async request(request) {
          walletRequests.push(request.method);
          if (request.method === 'eth_call') throw new Error('simulated proof revert');
          return `0x${'ff'.repeat(32)}`;
        },
      },
      refreshClaimWalletAccount: async () => {},
      log: () => {},
    },
  );
  await assert.rejects(
    () => sendGate(prepared.transaction, RECIPIENT, { chainId: 1 }, 'claim'),
    /simulated proof revert/,
  );
  assert.deepEqual(walletRequests, ['eth_call']);
});

// The page's claim loop, run against a scripted relay.
function claimLoopPage(script) {
  const html = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-live.html'), 'utf8');
  const begin = html.indexOf('async function reconcileBrowserClaim');
  const end = html.indexOf("$('btnFwClaim').onclick", begin);
  const calls = [];
  const sent = [];
  const store = {};
  const ctx = {
    HEX32_RE: /^0x[0-9a-fA-F]{64}$/,
    isPlainObject: (value) => !!value && typeof value === 'object' && !Array.isArray(value),
    structuredClone,
    setTimeout: (fn) => setImmediate(fn),
    log: () => {},
    walletAccount: RECIPIENT,
    call: async () => '{}',
    claimApi: async (pathname, body) => {
      calls.push(pathname.replace('/api/browser-claim/', ''));
      return script(pathname.replace('/api/browser-claim/', ''), body, sent);
    },
    readLocalClaim: () => (store.local ? { ...store.local } : null),
    saveLocalClaim: (_digest, _slot, patch) => { store.local = { ...(store.local || {}), ...patch }; },
    validateBrowserClaimPinnedRecord: (value) => value,
    validateBrowserClaimPrepared: (value) => value,
    validateBrowserClaimAction: (value) => value,
    sendExactBrowserClaimTransaction: async (transaction) => {
      sent.push(transaction.data);
      return `0x${String(sent.length).padStart(64, '0')}`;
    },
  };
  vm.createContext(ctx);
  vm.runInContext(html.slice(begin, end), ctx);
  return { claim: ctx.claimOneBrowserBalance, calls, sent, store };
}

test('a reverted funding transaction (pull front-run) sends the page back to /next, not into a dead poll', async () => {
  const record = { operationId: `0x${'ab'.repeat(32)}`, authority: {}, claim: { recipient: RECIPIENT } };
  let nextCalls = 0;
  const page = claimLoopPage((route, body) => {
    if (route === 'delegate-proof') return { status: 'done', artifact: {} };
    if (route === 'prepare') return { ...record, status: 'accepted' };
    if (route === 'next') {
      nextCalls += 1;
      const kind = nextCalls === 1 ? 'funding' : 'payout';
      return { ...record, status: 'action-ready', action: { kind, txHash: null }, transaction: { data: kind } };
    }
    if (route === 'reconcile-action') {
      // The first (funding) transaction reverted: the relay released its hash.
      return body.txHash.endsWith('1')
        ? { ...record, status: 'action-ready', action: { kind: 'funding', txHash: null } }
        : { ...record, status: 'paid' };
    }
    throw new Error(`unexpected ${route}`);
  });
  const context = { finalized: { closeIntentDigest: `0x${'01'.repeat(32)}` } };
  const paid = await page.claim(context, {}, { tokenSlot: 0 });
  assert.equal(paid.status, 'paid');
  assert.deepEqual(page.sent, ['funding', 'payout']);
  assert.deepEqual(page.calls, ['delegate-proof', 'prepare', 'next', 'reconcile-action', 'next', 'reconcile-action']);
});

test('a resumed claim forgets a reverted action hash and a reverted submit hash', async () => {
  const record = { operationId: `0x${'ab'.repeat(32)}`, authority: {}, claim: { recipient: RECIPIENT } };
  const dead = `0x${'dd'.repeat(32)}`;
  const page = claimLoopPage((route, body) => {
    if (route === 'status') return { ...record, status: 'action-pending', action: { kind: 'funding', txHash: dead } };
    if (route === 'reconcile-action' && body.txHash === dead) {
      return { ...record, status: 'action-ready', action: { kind: 'funding', txHash: null } };
    }
    if (route === 'next') return { ...record, status: 'action-ready', action: { kind: 'payout', txHash: null }, transaction: { data: 'payout' } };
    if (route === 'reconcile-action') return { ...record, status: 'paid' };
    throw new Error(`unexpected ${route}`);
  });
  page.store.local = { ...record, actionTxHash: dead, actionKind: 'funding' };
  const context = { finalized: { closeIntentDigest: `0x${'01'.repeat(32)}` } };
  assert.equal((await page.claim(context, {}, { tokenSlot: 0 })).status, 'paid');
  assert.deepEqual(page.calls, ['status', 'reconcile-action', 'next', 'reconcile-action'], 'no second proof, no dead poll');
  assert.deepEqual(page.sent, ['payout']);

  const submit = claimLoopPage((route) => {
    if (route === 'delegate-proof') return { status: 'done', artifact: {} };
    if (route === 'prepare') return { ...record, status: 'prepared', submitTxHash: null, transaction: { data: 'submit' } };
    if (route === 'reconcile-submit') return { ...record, status: 'prepared', submitTxHash: null };
    throw new Error(`unexpected ${route}`);
  });
  await assert.rejects(() => submit.claim(context, {}, { tokenSlot: 0 }), /reverted; retry the claim/);
  assert.equal(submit.store.local.submitTxHash, null);
});

test('the claim key leaves the page only after the wallet\'s own provider shows the manager Closed at that state', async () => {
  const html = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-live.html'), 'utf8');
  const begin = html.indexOf('async function assertClaimCloseOnL1');
  const end = html.indexOf('async function ensureFinalizedClaimSnapshot', begin);
  const word = (n) => `0x${n.toString(16).padStart(64, '0')}`;
  const finalized = {
    closeIntentDigest: `0x${'01'.repeat(32)}`,
    finalChannelStateDigest: `0x${'02'.repeat(32)}`,
    finalBalanceStateH1: `0x${'03'.repeat(32)}`,
  };
  const context = { authority: { manager: MANAGER }, finalized };
  const check = (answers) => {
    const asked = [];
    const ctx = {
      HEX32_RE: /^0x[0-9a-fA-F]{64}$/,
      ensureChain: async () => {},
      walletProvider: {
        async request({ method, params }) {
          assert.equal(method, 'eth_call');
          assert.equal(params[0].to, MANAGER);
          asked.push(params[0].data);
          return answers[params[0].data];
        },
      },
    };
    vm.createContext(ctx);
    vm.runInContext(html.slice(begin, end), ctx);
    return ctx.assertClaimCloseOnL1(context, { chainId: 1 }).then(() => asked);
  };
  const closed = {
    '0x0bc5db6a': word(2),
    '0x998363a7': finalized.closeIntentDigest,
    '0x003cd8f9': finalized.finalChannelStateDigest,
    '0x81405673': finalized.finalBalanceStateH1,
  };
  assert.equal((await check(closed)).length, 4);
  // A live channel (status Active, nothing finalized) that the relay calls Closed.
  await assert.rejects(() => check({ ...closed, '0x0bc5db6a': word(0) }), /claim key is not sent/);
  await assert.rejects(() => check({ ...closed, '0x003cd8f9': word(0) }), /claim key is not sent/);
  await assert.rejects(() => check({ ...closed, '0x81405673': `0x${'09'.repeat(32)}` }), /claim key is not sent/);
  await assert.rejects(() => check({ ...closed, '0x998363a7': '0x' }), /claim key is not sent/);
  // Selectors are the Manager's getters, and the check runs before any delegation is exported.
  for (const [name, selector] of [
    ['channelStatus', '0x0bc5db6a'], ['finalizedCloseIntentDigest', '0x998363a7'],
    ['finalizedChannelStateDigest', '0x003cd8f9'], ['finalizedBalanceStateH1', '0x81405673'],
  ]) assert.equal(MANAGER_INTERFACE.getFunction(name).selector, selector);
  const handler = html.slice(html.indexOf("$('btnFwClaim').onclick"));
  assert.ok(handler.indexOf('assertClaimCloseOnL1(') > 0);
  assert.ok(handler.indexOf('assertClaimCloseOnL1(') < handler.indexOf('claimOneBrowserBalance('));
});
