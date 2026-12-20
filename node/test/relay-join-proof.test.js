'use strict';
// hunt-3 J1-05 / E3-08 (exit-address squatting): the relay admits a join only with a
// `personal_sign` by the L1 exit address it names, over a fixed text naming the deployment, the
// channel and the joining channel key. Off the devnet by default; nothing is written, and the CLI
// is not run, for a join without it.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
const { Wallet } = require('ethers');
const identity = require('../common/wallet-join-identity');
const source = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-relay.js'), 'utf8');
const html = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/wallet-live.html'), 'utf8');

const ROLLUP = '0x' + '3C'.repeat(20), PKG = '0x' + 'aB'.repeat(32);
const owner = new Wallet('0x' + '11'.repeat(32)), squatter = new Wallet('0x' + '22'.repeat(32));
const DEPLOYMENT = { chainId: 11155111, rollup: ROLLUP, channel: 7 };
const text = (over = {}) => identity.joinProofMessage({ ...DEPLOYMENT, pkG: PKG, ...over });

test('the join text names the deployment, the channel and the channel key, in one spelling', () => {
  assert.equal(text(), [
    'INTMAX3 channel join',
    'I control this address and join the channel below with it as my exit address.',
    'chain id: 11155111', 'rollup: 0x' + '3c'.repeat(20), 'channel: 7', 'channel key: 0x' + 'ab'.repeat(32),
  ].join('\n'));
  assert.equal(text({ rollup: ROLLUP.toLowerCase(), pkG: PKG.toUpperCase().replace('0X', '0x'), chainId: '11155111' }), text());
  for (const bad of [{ chainId: 0 }, { rollup: '0x12' }, { channel: 0 }, { pkG: '0x12' }]) assert.throws(() => text(bad), /join proof/);
});

test('the page signs exactly the text the relay verifies', () => {
  const start = html.indexOf('function joinProofMessage('), end = html.indexOf('/** ERC-20 `approve(spender, amount)`', start);
  assert.ok(start > 0 && end > start);
  const ctx = { TextEncoder, HEX20_RE: /^0x[0-9a-fA-F]{40}$/, HEX32_RE: /^0x[0-9a-fA-F]{64}$/ };
  vm.createContext(ctx);
  vm.runInContext(html.slice(start, end), ctx);
  assert.equal(ctx.joinProofMessage({ ...DEPLOYMENT, pkG: PKG }), text());
  assert.equal(ctx.utf8Hex(text()), '0x' + Buffer.from(text(), 'utf8').toString('hex'));
  // …and sends it, off the devnet, with the contribution it joins with.
  assert.match(html, /if \(deployment\.chainId !== 31337\) \{[\s\S]{0,400}method: 'personal_sign',\s*params: \[utf8Hex\(joinProofMessage\(\{ chainId: deployment\.chainId, rollup: deployment\.rollup, channel: activeCh, pkG: myPkG \}\)\), walletAccount\]/);
  assert.match(html, /joinBody = JSON\.stringify\(\{ \.\.\.JSON\.parse\(contribution\), joinProof \}\);/);
});

test('only the named exit address can produce the proof, and only for this join', async () => {
  const contribution = { pkG: PKG, recipient: owner.address };
  const good = await owner.signMessage(text());
  identity.assertJoinProof(DEPLOYMENT, contribution, good);
  identity.assertJoinProof(DEPLOYMENT, { ...contribution, recipient: owner.address.toLowerCase() }, good);
  const refused = (deployment, c, signature, why) => assert.throws(() => identity.assertJoinProof(deployment, c, signature),
    (e) => e.status === 403 && e.code === 'JOIN_PROOF_REQUIRED' && why.test(e.message) && /Nothing was changed/.test(e.message));
  refused(DEPLOYMENT, contribution, undefined, /needs a wallet signature/);
  refused(DEPLOYMENT, contribution, '0x1234', /needs a wallet signature/);
  // The squatter names the owner's address but can only sign with its own key.
  refused(DEPLOYMENT, contribution, await squatter.signMessage(text()), /not by the exit address/);
  // The owner's signature for another key, channel, rollup or chain is good for none of these.
  refused(DEPLOYMENT, { ...contribution, pkG: '0x' + 'cd'.repeat(32) }, good, /not by the exit address/);
  refused({ ...DEPLOYMENT, channel: 8 }, contribution, good, /not by the exit address/);
  refused({ ...DEPLOYMENT, rollup: '0x' + '4d'.repeat(20) }, contribution, good, /not by the exit address/);
  refused({ ...DEPLOYMENT, chainId: 1 }, contribution, good, /not by the exit address/);
  refused(DEPLOYMENT, { pkG: PKG }, good, /names no L1 exit address/);
  refused(DEPLOYMENT, { pkG: 'nope', recipient: owner.address }, good, /not valid/);
});

// ── the relay route ─────────────────────────────────────────────────────────────────────────────
function relay({ devnet = false, env = {} } = {}) {
  const start = source.indexOf('const joinProofRequired'), end = source.indexOf('// Latest fully-signed channel snapshot', start);
  assert.ok(start > 0 && end > start);
  const written = [], cliRuns = [];
  let handler;
  const ctx = {
    process: { env }, console: { error() {} }, isDevnet: () => devnet, relayChainId: () => (devnet ? 31337 : 11155111),
    app: { post: (_url, h) => { handler = h; } }, reqChannel: () => 7, withLock: (_ch, fn) => Promise.resolve().then(fn),
    rollupOf: () => ROLLUP, chDir: () => 'ch7', wc: (_ch, name) => name,
    require: (name) => (/wallet-join-identity$/.test(name) ? identity : assert.fail('unexpected require ' + name)),
    fs: {
      mkdirSync() {}, existsSync: () => false,
      writeFileSync: (file, value) => written.push([file, JSON.parse(value)]),
      readFileSync: () => { throw new Error('stop after the CLI in this sandbox'); },
    },
    cli: (_ch, args) => { cliRuns.push(args[0]); },
    fullCliError: (e) => e.message,
  };
  vm.createContext(ctx);
  vm.runInContext(source.slice(start, end), ctx);
  const join = (body) => new Promise((resolve) => handler({ body, query: { channel: '7' } },
    { status(code) { this.code = code; return this; }, json(value) { resolve({ status: this.code, body: value, written, cliRuns }); } }));
  return { join };
}

test('off the devnet a join without the exit address\'s signature writes nothing and runs no CLI', async () => {
  const contribution = { pkG: PKG, recipient: owner.address, regevPk: { a: [1], b: [2] } };
  for (const joinProof of [undefined, await squatter.signMessage(text())]) {
    const r = await relay().join({ ...contribution, ...(joinProof ? { joinProof } : {}) });
    assert.deepEqual([r.status, r.body.code], [403, 'JOIN_PROOF_REQUIRED']);
    assert.deepEqual([r.written, r.cliRuns], [[], []]);
  }
  // With it, the CLI gets the contribution WITHOUT the proof field.
  const ok = await relay().join({ ...contribution, joinProof: await owner.signMessage(text()) });
  assert.deepEqual(ok.cliRuns, ['init']);
  assert.deepEqual(ok.written, [['contribution.json', contribution]]);
});

test('the devnet joins without a proof; INTMAX_JOIN_PROOF overrides the default both ways', async () => {
  const contribution = { pkG: PKG, recipient: owner.address };
  assert.deepEqual((await relay({ devnet: true }).join(contribution)).cliRuns, ['init']);
  // A proof sent anyway is still kept away from the CLI.
  assert.deepEqual((await relay({ devnet: true }).join({ ...contribution, joinProof: '0x00' })).written, [['contribution.json', contribution]]);
  assert.equal((await relay({ devnet: true, env: { INTMAX_JOIN_PROOF: '1' } }).join(contribution)).status, 403);
  assert.deepEqual((await relay({ env: { INTMAX_JOIN_PROOF: '0' } }).join(contribution)).cliRuns, ['init']);
});

test('the public-chain acceptance script signs its joins', () => {
  const script = fs.readFileSync(path.join(__dirname, '../../hosting/wallet/test/wallet-public-chain-e2e.js'), 'utf8');
  assert.match(script, /cast\('rpc', 'personal_sign', '0x' \+ Buffer\.from\(message, 'utf8'\)\.toString\('hex'\), u\.address\)/);
  assert.match(script, /api\(u\.ch, '\/api\/init', \{ \.\.\.contribution, joinProof \}\)/);
});
