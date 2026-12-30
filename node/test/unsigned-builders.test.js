'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

// A cheap source sentinel, not a substitute for the Rust happy-path tests: proposal
// construction must never release a channel-state signature before host admission.
// `wallet_core` is a root file plus role modules under `src/wallet_core/`; the builders live in
// the modules, so the sentinel reads all of them (unit-test modules excluded).
const walletCoreRoot = path.join(__dirname, '../../src');
const moduleDir = path.join(walletCoreRoot, 'wallet_core');
const source = [
  path.join(walletCoreRoot, 'wallet_core.rs'),
  ...fs.readdirSync(moduleDir)
    .filter(name => name.endsWith('.rs') && !name.endsWith('tests.rs'))
    .sort()
    .map(name => path.join(moduleDir, name)),
].map(file => fs.readFileSync(file, 'utf8')).join('\n');

function functionBody(name, visibility) {
  const start = source.indexOf(`${visibility}fn ${name}(`);
  assert.notEqual(start, -1, `missing proposal builder ${name}`);
  const end = source.indexOf('\n}\n', start);
  assert.ok(end > start, `missing top-level function end for ${name}`);
  return source.slice(start, end + 2);
}

// The public builder plus the private `*_with` body it delegates to (the decrypted builders
// are thin wrappers over one body each; the witnessed builders were retired on 2026-10-15): the
// sentinel must see the code that actually constructs the proposal, not just the thin wrapper.
function publicFunction(name) {
  let body = functionBody(name, 'pub ');
  const delegate = body.match(/\b(build_\w+_with)\(/);
  if (delegate) body += functionBody(delegate[1], '');
  return body;
}

const builders = [
  'build_send_token_decrypted',
  'build_refresh',
  'build_inter_channel_send_token_at_base_nonce_decrypted',
  'build_burn_send_token_at_base_nonce_decrypted',
  'build_inter_channel_credit',
  'build_l1_deposit_import',
  'build_token_register',
];

for (const name of builders) {
  test(`${name} does not sign a channel-state proposal`, () => {
    assert.doesNotMatch(
      publicFunction(name),
      /\b(?:sign_state|sign_state_if_backed|sign_member_if_present|add_signature)\s*\(/,
      'state signing belongs to the explicit checked co-signing boundary',
    );
  });
}

for (const name of [
  'build_send_token_decrypted',
  'build_inter_channel_send_token_at_base_nonce_decrypted',
]) {
  test(`${name} retains the sender's separate A11 transaction authorization`, () => {
    assert.match(publicFunction(name), /\bsign_channel_tx_sender\s*\(/);
  });
}
