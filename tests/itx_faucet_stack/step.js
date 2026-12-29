'use strict';
// One producer-backed channel step for tests/itx_faucet_cli_e2e.rs, on the stack that
// tests/close_lifecycle_stack/provision.js left behind (same INTMAX_WORK_DIR, same anvil).
//
// `channel_member` releases the signatures of a token registration or an L1 deposit import only
// against an exit kit proved for the exact successor state, and only the resident block producer /
// live balance daemon can prove one. Each step below is the product's own sequence for that
// transition, through the same api/lib modules the relay's routes use, with nothing mocked:
//
//   register-token <baseTokenIndex>          api/routes/channel-init.js  POST /register-token
//   import <slot> <txHash> <bound|unbound>   api/lib/deposit-pipeline.js importL1Deposit
//   cosign <payload.json> <cosigned.json>    api/routes/channel-send.js  POST /send
//   journal <txHash> <depositIndex>          api/lib/deposit-sequencer.js journalRun
//
// `journal` exists because the producer consumes the rollup's L1 deposits strictly in deposit-index
// order, whatever their recipient: a deposit addressed to another channel is journaled in a block
// of its own, crediting no one, so the deposits behind it can be imported.
//
// The block producer is respawned over its journal for the step and stopped with it.
//
// Usage: node step.js <channel> <step> [args…]
// Env: RPC, INTMAX_WORK_DIR, INTMAX_CHANNELS, CHANNEL_MEMBER_BIN, BLOCK_PRODUCER_BIN,
//      INTMAX_INSECURE_DETERMINISTIC_KEYS=1.
const path = require('path');

const REPO = path.resolve(__dirname, '..', '..');
const lib = name => require(path.join(REPO, 'api', 'lib', name));
const cliModule = lib('cli');
const producer = lib('block-producer');
const walletL1 = lib('wallet-l1');
const { importL1Deposit } = lib('deposit-pipeline');
const { cliWithPreparedExitKit, installHeadExitKit } = lib('exit-kit');
const { flushPublishedHead, publishOffchainSnapshot } = lib('producer-head');
const { cli, wc, readJson } = cliModule;

const step = message => console.log(`[step] ${new Date().toISOString().slice(11, 19)} ${message}`);

async function main() {
  const ch = Number(process.argv[2]);
  const [name, ...args] = process.argv.slice(3);
  if (!Number.isSafeInteger(ch) || ch <= 0 || !name) throw new Error('usage: step.js <channel> <step> [args…]');
  if (cliModule.chainId() !== cliModule.DEVNET_CHAIN_ID) throw new Error('these steps are the devnet (31337) path');
  walletL1.configure(cliModule.rollupOf(ch));
  // The daemon of the previous step is signalled, not awaited, when that step exits: until it has
  // released the journal lock a new daemon refuses to start.
  for (let attempt = 0; ; attempt++) {
    try { await producer.status(); break; } catch (error) {
      if (attempt >= 120 || !/block producer exited/.test(String(error && error.message))) throw error;
      await new Promise(resolve => setTimeout(resolve, 250));
    }
  }

  if (name === 'register-token') {
    const [tokenIndex] = args;
    await flushPublishedHead(ch);
    step(`register-token ${tokenIndex} (pre-sign exit kit, N-of-N TokenRegister, exit kit of the new head)`);
    const out = await cliWithPreparedExitKit(ch, ['register-token', String(tokenIndex), 'token_register_cosigned.json']);
    console.log(String(out));
    await publishOffchainSnapshot(ch, readJson(wc(ch, 'channel_snapshot.json')).state);
    await installHeadExitKit(ch);
  } else if (name === 'import') {
    const [slot, txHash, binding] = args;
    if (!['bound', 'unbound'].includes(binding)) throw new Error('import needs <slot> <txHash> <bound|unbound>');
    cliModule.sh('cast', ['rpc', 'anvil_mine', '0x4', '--rpc-url', cliModule.RPC]);
    step(`importing ${txHash} into slot ${slot} (producer block, pre-sign exit kit, N-of-N import)`);
    await importL1Deposit(ch, Number(slot), txHash, { allowUnboundDepositor: binding === 'unbound' });
    // The import starts a publication of the producer history in the background; let it finish
    // before the daemon is stopped.
    await walletL1.publishPending(ch);
  } else if (name === 'cosign') {
    const [payload, cosigned] = args;
    await flushPublishedHead(ch);
    console.log(String(cli(ch, ['cosign', payload, cosigned])));
    await publishOffchainSnapshot(ch, readJson(wc(ch, cosigned)));
  } else if (name === 'journal') {
    const [txHash, index] = args;
    cliModule.sh('cast', ['rpc', 'anvil_mine', '0x4', '--rpc-url', cliModule.RPC]);
    cli(ch, ['inspect-l1-deposit', txHash, cliModule.RPC, 'sequencer_deposit.json', '--journal-only', String(index)]);
    const receipt = await producer.postDeposit(readJson(wc(ch, 'sequencer_deposit.json')));
    step(`journaled L1 deposit #${index} in producer block ${receipt.blockNumber}`);
  } else {
    throw new Error(`unknown step ${name}`);
  }
  step(`${name}: done`);
}

main().then(() => { producer.stop(); process.exit(0); }, (e) => {
  console.error(e && (e.stack || e.message) || e);
  for (const stream of [e && e.stdout, e && e.stderr]) if (stream) console.error(String(stream));
  try { producer.stop(); } catch (_) { /* already down */ }
  process.exit(1);
});
