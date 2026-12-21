'use strict';
// Public snapshot identities only. Never infer a channel secret from an L1 wallet address.
// `deploying`: this channel's settlement deployment is in flight (PREPARED). Delegates join freely
// before and after a deployment; only while one is in flight is a NEW key refused, because the
// deployment registers exactly the participant snapshot it was prepared for. (The sig-cluster —
// the cosigners — is a different set with a different rule: it never changes after deployment.)
function assertJoinIdentity(snapshot, contribution, deploying) {
  if (!snapshot) return;
  const lower = value => String(value || '').toLowerCase();
  const members = snapshot.members || [];
  const recipients = snapshot.state.balanceState.recipients;
  const existing = members.find(member => lower(member.pkG) === lower(contribution.pkG));
  const channel = snapshot.record.channelId;
  const fail = (code, message) => { throw Object.assign(new Error(message), {status:409, code}); };
  if (existing) {
    const bound = recipients[existing.slot];
    if (lower(bound) !== lower(contribution.recipient)) {
      fail('WALLET_ACCOUNT_MISMATCH', `Channel ${channel} belongs to MetaMask ${bound}. The connected account is ${contribution.recipient}. Switch the connected MetaMask account before continuing.`);
    }
    return;
  }
  // One Regev key has one slot (Immunefi #105082). A post-close incoming payment names its payee
  // by Regev key and is paid at the exit address signed for that key's slot, so a NEW identity
  // that brings a key which already has a slot (and so a second exit address for it) is refused.
  // `channel_member init` enforces this against the signed slot leaves; this is the same refusal,
  // with a reason, before the CLI runs.
  const sameRegevKey = (a, b) => !!a && !!b && Array.isArray(a.a) && Array.isArray(a.b)
    && JSON.stringify([a.a, a.b]) === JSON.stringify([b.a, b.b]);
  const keyHolder = members.find(member => sameRegevKey(contribution.regevPk, member.regevPk));
  if (keyHolder) {
    fail('REGEV_KEY_ALREADY_JOINED', `This encryption key already belongs to slot ${keyHolder.slot} of channel ${channel}. A key joins a channel once; generate a new channel key to join as another participant. Nothing was changed.`);
  }
  if (!deploying) return;
  const delegates = members.filter(member => member.slot >= snapshot.record.memberCount);
  const sameAddress = delegates.find(member => lower(recipients[member.slot]) === lower(contribution.recipient));
  if (sameAddress) {
    fail('CHANNEL_KEY_MISMATCH', `This MetaMask address is already joined to channel ${channel}, but this browser has a different channel key. Open the browser and exact URL used for the first Join. MetaMask alone cannot restore the channel key. Keep the saved keys; do not Clear.`);
  }
  fail('SETTLEMENT_DEPLOYING', `Channel ${channel} is registering its settlement contract on L1 right now, so new members are paused until it finishes. Retry Join in a few minutes; nothing was changed.`);
}

// J1-05 / E3-08 (exit-address squatting). A join names the L1 address its slot is paid at
// (`recipient`), and deposits made from that address are credited to that slot. Without proof,
// the first caller naming an address took every deposit made from it and locked its owner out.
// A join therefore carries an EIP-191 `personal_sign` by `recipient` over this fixed text, which
// names the deployment (chain id, rollup), the channel and the joining channel key, so a
// signature made for one join is good for nothing else. It also names the exit address, the
// site the user joins through and the time it was made: a wallet shows these lines, so a page on
// another host that asks for this signature (with ITS channel key, to get a slot it controls
// bound to the signer's address) has to show the real site's name, and the signature is refused
// after JOIN_PROOF_MAX_AGE_S. The page builds the same text
// (wallet-live.html `joinProofMessage`; node/test/relay-join-proof.test.js compares the two).
const JOIN_PROOF_MAX_AGE_S = 600;
function joinProofMessage({ chainId, rollup, channel, pkG, recipient, site, issued }) {
  if (!Number.isSafeInteger(Number(chainId)) || Number(chainId) <= 0) throw new Error('join proof: chain id');
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(rollup))) throw new Error('join proof: rollup address');
  if (!Number.isSafeInteger(Number(channel)) || Number(channel) <= 0) throw new Error('join proof: channel');
  if (!/^0x[0-9a-fA-F]{64}$/.test(String(pkG))) throw new Error('join proof: channel key');
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(recipient))) throw new Error('join proof: exit address');
  if (!/^[A-Za-z0-9.:\[\]-]{1,255}$/.test(String(site))) throw new Error('join proof: site');
  if (!Number.isSafeInteger(issued) || issued <= 0) throw new Error('join proof: issue time');
  return [
    'INTMAX3 channel join',
    'I control this address and join the channel below with it as my exit address.',
    'chain id: ' + Number(chainId),
    'rollup: ' + String(rollup).toLowerCase(),
    'channel: ' + Number(channel),
    'channel key: ' + String(pkG).toLowerCase(),
    'exit address: ' + String(recipient).toLowerCase(),
    'site: ' + String(site).toLowerCase(),
    'issued: ' + issued,
  ].join('\n');
}
// Throws 403 JOIN_PROOF_REQUIRED unless `proof` = { signature, issued } is `contribution.recipient`'s
// recent personal_sign over the text for (`deployment`, `contribution.pkG`). `deployment` =
// { chainId, rollup, channel, site } as THIS host knows them, never values from the request.
function assertJoinProof(deployment, contribution, proof, now = Date.now()) {
  const { signature, issued } = (proof && typeof proof === 'object') ? proof : {};
  const fail = (message) => { throw Object.assign(new Error(message + ' Nothing was changed.'), { status: 403, code: 'JOIN_PROOF_REQUIRED' }); };
  const recipient = String((contribution && contribution.recipient) || '');
  if (!/^0x[0-9a-fA-F]{40}$/.test(recipient)) fail('The join names no L1 exit address.');
  if (typeof signature !== 'string' || !/^0x[0-9a-fA-F]{130}$/.test(signature)) {
    fail(`Joining with exit address ${recipient} needs a wallet signature (personal_sign) by that address over the join text.`);
  }
  if (!Number.isSafeInteger(issued) || Math.abs(Math.floor(now / 1000) - issued) > JOIN_PROOF_MAX_AGE_S) {
    fail('The join signature is older than 10 minutes (or this device\'s clock is off). Join again.');
  }
  let signer;
  try {
    signer = require('ethers').verifyMessage(joinProofMessage({ ...deployment, pkG: contribution.pkG, recipient, issued }), signature);
  } catch (e) { fail(`The join signature is not valid: ${String((e && e.message) || e).split('\n')[0].slice(0, 200)}.`); }
  if (signer.toLowerCase() !== recipient.toLowerCase()) {
    fail(`The join signature was made by ${signer}, not by the exit address ${recipient} it names.`);
  }
}
module.exports = { assertJoinIdentity, joinProofMessage, assertJoinProof };
