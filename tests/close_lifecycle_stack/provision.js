'use strict';
// Devnet provisioning for tests/close_lifecycle_cli_e2e.rs: one channel on a fresh anvil rollup,
// funded by a real L1 deposit, with a signer exit kit whose backing root is FINALIZED on L1.
//
// A close needs that: `submitCloseIntent` admits a head only with an attested CloseAssetBacking
// proof, and that proof is anchored at a finalized rollup state that holds the channel's Balance
// proof. Only the resident block producer / live balance daemon can produce it, so this script
// runs the product's own sequence through the same api/lib modules the relay uses, with nothing
// mocked:
//
//   Deploy.s.sol (validity verifier pinned to the producer's exported configuration)
//   -> setup-backing with an EMPTY genesis, init (sig-cluster + one delegate)
//   -> live balance created and bound to the signed genesis; deploy-settlement (devnet plan);
//      the producer admits the L1-registered channel; signer exit kit for the genesis head
//   -> a member deposits on L1 from its own account and the deposit is imported
//      (api/lib/deposit-pipeline.js `importL1Deposit`: producer block, live balance, pre-sign exit
//      kit, N-of-N import, exit kit of the new head)
//   -> the producer history is proved, posted and finalized on L1
//
// The settlement stack is deployed BEFORE the first deposit on purpose: the rollup installs its
// exit materializer only while it holds no escrow (`IntmaxRollup.registerSettlementManager`).
//
// It exits when the channel is ready to be closed; the block producer is stopped with it (every
// later step of the test is the CLI against L1).
//
// Usage: node provision.js <channel> <summary.json>
// Env: RPC, INTMAX_WORK_DIR, INTMAX_CHANNELS, INTMAX_INSECURE_DETERMINISTIC_KEYS=1,
//      LATE_INCOMING_VERIFIER, LATE_DEPOSIT_VERIFIER (deploy-settlement), DELEGATE_RECIPIENT,
//      CLI_RECIPIENT_SLOT_<n> (init), DEPOSITOR_KEY (the L1 key of slot 0's exit address; a
//      public anvil dev key), DEPOSIT_WEI.
const fs = require('fs');
const path = require('path');

const REPO = path.resolve(__dirname, '..', '..');
const lib = name => require(path.join(REPO, 'api', 'lib', name));
const cliModule = lib('cli');
const producer = lib('block-producer');
const walletL1 = lib('wallet-l1');
const { importL1Deposit } = lib('deposit-pipeline');
const { ensureLiveRegistration } = lib('live-registration');
const { installHeadExitKit } = lib('exit-kit');
const { cli, wc, readJson, writeJson, RPC } = cliModule;

const ANVIL0 = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const step = message => console.log(`[provision] ${new Date().toISOString().slice(11, 19)} ${message}`);

function deployRollup() {
  // The relay's own deploy (wallet-relay.js `deployRollup`).
  const out = cliModule.sh('forge', ['script', 'script/Deploy.s.sol', '--rpc-url', RPC, '--private-key', ANVIL0,
    '--broadcast', '--slow', '--code-size-limit', '50000'],
  { cwd: path.join(REPO, 'contracts'), env: { ...process.env, WALLET_VALIDITY_CONFIG: walletL1.deploymentConfig() } });
  const match = out.match(/IntmaxRollup\s*:\s*(0x[0-9a-fA-F]{40})/);
  if (!match) throw new Error('could not parse the IntmaxRollup address from the forge output');
  return match[1];
}

async function main() {
  const ch = Number(process.argv[2]);
  const summaryPath = process.argv[3];
  if (!Number.isSafeInteger(ch) || ch <= 0 || !summaryPath) throw new Error('usage: provision.js <channel> <summary.json>');
  if (cliModule.chainId() !== cliModule.DEVNET_CHAIN_ID) throw new Error('this provisioning is the devnet (31337) path');
  fs.mkdirSync(cliModule.chDir(ch), { recursive: true });

  step('exporting the producer validity configuration and deploying the rollup');
  const rollup = deployRollup();
  walletL1.configure(rollup);

  step(`rollup ${rollup}: setup-backing (empty genesis)`);
  cli(ch, ['setup-backing', RPC, rollup], { SETUP_BACKING_EMPTY_GENESIS: '1' });

  step('genesis: sig-cluster + one delegate');
  cli(ch, ['gen-contribution', '0', '1', 'contribution.json']);
  const contribution = readJson(wc(ch, 'contribution.json'));
  // The simulated delegate's default exit address is synthetic; an account with a key can claim.
  contribution.recipient = process.env.DELEGATE_RECIPIENT;
  writeJson(wc(ch, 'contribution.json'), contribution);
  cli(ch, ['init', 'contribution.json', 'channel_snapshot.json']);
  const snapshot = readJson(wc(ch, 'channel_snapshot.json'));

  // The relay's `/api/init` for an empty-genesis channel.
  step('settlement stack (deploy-settlement, devnet plan), live balance, L1 registration');
  const settlement = cliModule.ensureSettlement(ch);
  const backing = readJson(wc(ch, 'channel_backing.json'));
  const accountSalt = backing.base_private_state && backing.base_private_state.salt;
  if (accountSalt) await producer.liveInitWithAccountSalt(ch, accountSalt);
  else await producer.liveInit(ch);
  await producer.liveBindSnapshot(ch, snapshot);
  await ensureLiveRegistration(ch, snapshot);
  step('signer exit kit for the genesis head');
  await installHeadExitKit(ch);

  // A member's own deposit (the browser path): the depositor is slot 0's signed exit address, so
  // the import needs no unbound-depositor exception.
  const amount = BigInt(process.env.DEPOSIT_WEI);
  const fee = BigInt(cliModule.sh('cast', ['call', rollup, 'depositFee()(uint256)', '--rpc-url', RPC]).trim().split(/\s+/)[0]);
  step(`L1 deposit of ${amount} wei (fee ${fee}) to ${backing.deposit_recipient}`);
  const sent = JSON.parse(cliModule.sh('cast', ['send', rollup, 'deposit(bytes32,uint32,uint256,bytes32)',
    backing.deposit_recipient, '0', String(amount), '0x' + '00'.repeat(32), '--value', String(amount + fee),
    '--private-key', process.env.DEPOSITOR_KEY, '--rpc-url', RPC, '--json']));
  if (!/^0x[0-9a-f]{64}$/i.test(String(sent.transactionHash)) || !['0x1', '1'].includes(String(sent.status))) {
    throw new Error('the L1 deposit did not succeed');
  }
  cliModule.sh('cast', ['rpc', 'anvil_mine', '0x4', '--rpc-url', RPC]);
  step('importing the deposit into slot 0 (producer block, pre-sign exit kit, N-of-N import)');
  await importL1Deposit(ch, 0, sent.transactionHash, { allowUnboundDepositor: false });

  step('publishing the producer history to L1 (validity proof, post, finalize)');
  // The import started a publication in the background; wait for it, then publish what is left.
  await walletL1.publishPending(ch);
  await walletL1.publish(ch);
  const validity = await producer.validityStatus();
  const head = await producer.status();
  if (Number(validity.finalizedBlockNumber) !== Number(head.blockNumber)) {
    throw new Error(`producer head ${head.blockNumber} is not finalized (cursor ${validity.finalizedBlockNumber})`);
  }

  writeJson(summaryPath, {
    rollup,
    depositTx: sent.transactionHash,
    manager: settlement.manager,
    verifier: settlement.verifier,
    materializer: settlement.close_funding_materializer,
    producerBlockNumber: Number(head.blockNumber),
    exitKitEnvelope: wc(ch, 'installed_exit_kit.json'),
  });
  step(`ready: ${JSON.stringify(readJson(summaryPath))}`);
}

main().then(() => { producer.stop(); process.exit(0); }, (e) => {
  console.error(e && (e.stack || e.message) || e);
  for (const stream of [e && e.stdout, e && e.stderr]) if (stream) console.error(String(stream));
  try { producer.stop(); } catch (_) { /* already down */ }
  process.exit(1);
});
