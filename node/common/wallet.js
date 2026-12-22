'use strict';
// src/constants.rs MAX_CHANNEL_MEMBERS = 2^20 balance slots: the highest slot index.
const MAX_SLOT_INDEX = (1 << 20) - 1;
// Delegate proving backend (DESIGN.md §2.2/§4). Wraps the WASM wallet built with
// `hosting/build-wallet-node-wasm.sh` (output dir `pkg-node/`). Secrets live
// only in the in-process WASM session and are never serialized (matches wasm_wallet.rs).
//
// The WASM module is LAZY-loaded so this file imports without the build present (pure-logic unit
// tests do not need it). If the module is missing, methods throw a clear, actionable error.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { proveClaimDelegationSync } = require('../claim-prover');

const U64_MAX = (1n << 64n) - 1n;

function exactNumber(value, maximum, label, minimum = 0) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || Object.is(value, -0)
      || value < minimum || value > maximum) {
    throw new Error(`${label} must be an exact safe integer in ${minimum}..${maximum}`);
  }
  return value;
}

function optionalNumber(value, maximum, label) {
  // Preserve the documented WASM Option default, but never let booleans, strings or fractions
  // reach wasm-bindgen's numeric coercions/truncation.
  return value == null ? undefined : exactNumber(value, maximum, label);
}

function exactAmount(value) {
  let parsed;
  if (typeof value === 'bigint') parsed = value;
  else if (typeof value === 'number' && Number.isSafeInteger(value) && !Object.is(value, -0)) parsed = BigInt(value);
  else if (typeof value === 'string' && /^(0|[1-9][0-9]*)$/.test(value)) parsed = BigInt(value);
  else throw new Error('amount must be a canonical u64 integer (use decimal text or bigint above the JS safe-integer limit)');
  if (parsed < 0n || parsed > U64_MAX) throw new Error('amount is outside the u64 range');
  return parsed;
}

// Credit evidence for the WASM: JSON text of the record array, or undefined when the caller has
// none (the WASM then accepts only a view whose credits it already verified).
function evidenceText(evidence) {
  if (evidence == null) return undefined;
  if (typeof evidence === 'string') return evidence;
  if (!Array.isArray(evidence)) throw new TypeError('credit evidence must be an array of records or its JSON text');
  return JSON.stringify(evidence);
}

function requiredBaseNonce(value, operation) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || Object.is(value, -0)
      || value < 0 || value > 0xffffffff) {
    throw new Error(`a current uint32 base nonce is required for ${operation} (an exact numeric integer)`);
  }
  return value;
}

// One stored seed, one key pair per (chain, rollup, channel): a delegated Regev secret key
// (claim delegation) must not decrypt the same owner's slot in another channel or redeployment.
// Same derivation as the wallet page (`channelKeySeed` in hosting/wallet/wallet-live.html).
function channelKeySeed(seedHex, { chainId, rollup, channel } = {}) {
  const seed = String(seedHex).replace(/^0x/, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(seed) || !Number.isSafeInteger(Number(chainId)) || Number(chainId) <= 0
      || !/^0x[0-9a-fA-F]{40}$/.test(String(rollup)) || !Number.isSafeInteger(channel) || channel < 0) {
    throw new Error('channelKeySeed needs a 32-byte hex seed and { chainId, rollup, channel }');
  }
  return crypto.createHash('sha256').update(
    ['intmax3-channel-key-v1', seed, Number(chainId), String(rollup).toLowerCase(), channel].join('|'),
  ).digest('hex');
}

class Wallet {
  constructor({ pkgDir, claimProver, verifiedHeadPath } = {}) {
    this.pkgDir = pkgDir || path.join(__dirname, '..', '..', 'pkg-node');
    this.claimProver = claimProver || null;
    // Where the session's record of the cells it verified and the ciphertexts it built is kept
    // across restarts (wallet_verified_head). A claim decrypts, and so publishes, only a cell
    // that record accounts for; without the file a restarted wallet takes its first head on the
    // ciphertext screen alone.
    this.verifiedHeadPath = verifiedHeadPath || null;
    this.wasm = null;
    this.initialized = false;
  }

  _load() {
    if (this.wasm) return this.wasm;
    let mod;
    try {
      // eslint-disable-next-line import/no-dynamic-require, global-require
      mod = require(path.join(this.pkgDir, 'intmax3_zkp.js'));
    } catch (e) {
      throw new Error(
        `WASM wallet not found at ${this.pkgDir}. Build it with: ` +
          `hosting/build-wallet-node-wasm.sh  (cause: ${e.message})`
      );
    }
    this.wasm = mod;
    return mod;
  }

  // Browser builds expose a wasm-bindgen-rayon pool. The CommonJS Node build deliberately uses
  // sequential fallbacks because wasm-bindgen-rayon's worker helper supports `web`, not `nodejs`.
  // Keep this conditional so the wrapper remains compatible with either packaging target.
  async initialize(numThreads) {
    if (this.initialized) return;
    const w = this._load();
    if (typeof w.initThreadPool === 'function') {
      const requested = numThreads == null ? 2 : Number(numThreads);
      if (!Number.isSafeInteger(requested) || requested < 1 || requested > 64) {
        throw new Error('wasmThreads must be an integer in 1..64');
      }
      await w.initThreadPool(requested);
    }
    this.initialized = true;
  }

  // hunt-3 H1-C3: bind the WASM session to ONE deployment (L1 chain id + IntmaxRollup address)
  // before it is shown a head. Unbound, the session pins the deployment of the first head it
  // imports, so "the wallet refuses a foreign deployment" would mean nothing. The caller passes
  // the deployment it is configured for (or, for a relay client, the one the relay reports). A
  // keygen starts a new session, so the binding is re-applied after every keygen.
  setDeployment({ chainId, rollup } = {}) {
    if (!/^[1-9][0-9]*$/.test(String(chainId)) || !/^0x[0-9a-fA-F]{40}$/.test(String(rollup))) {
      throw new Error('setDeployment needs { chainId: positive integer, rollup: 0x + 40 hex }');
    }
    this.deployment = { chainId: String(chainId), rollup: String(rollup) };
    if (this.hasSession) this._bindDeployment();
  }
  // Persist the record before the caller can act on what was just built or imported.
  _saveVerifiedHead() {
    if (!this.verifiedHeadPath) return;
    const w = this._load();
    if (typeof w.wallet_verified_head !== 'function') {
      throw new Error('this WASM wallet build keeps no record of the cells it verified (wallet_verified_head is missing); rebuild it with hosting/build-wallet-node-wasm.sh');
    }
    const record = w.wallet_verified_head();
    if (typeof record !== 'string' || !record || record === 'null') return;
    const tmp = this.verifiedHeadPath + '.tmp';
    const fd = fs.openSync(tmp, 'w', 0o600);
    try { fs.writeSync(fd, record); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.renameSync(tmp, this.verifiedHeadPath);
  }
  // The WASM refuses a record its key did not issue; a stale file of another key stops the start.
  _restoreVerifiedHead() {
    if (!this.verifiedHeadPath || !fs.existsSync(this.verifiedHeadPath)) return;
    this._load().wallet_restore_verified_head(fs.readFileSync(this.verifiedHeadPath, 'utf8'));
  }
  _bindDeployment() {
    const w = this._load();
    if (typeof w.wallet_set_deployment !== 'function') {
      throw new Error('this WASM wallet build cannot bind its session to a deployment (wallet_set_deployment is missing); rebuild it with hosting/build-wallet-node-wasm.sh');
    }
    if (!this.deployment) throw new Error('call wallet.setDeployment({ chainId, rollup }) before importing a channel head');
    return w.wallet_set_deployment(this.deployment.chainId, this.deployment.rollup);
  }

  // Identity / session. With `scope` ({ chainId, rollup, channel }) the key pair is the one of
  // that channel of that deployment (`channelKeySeed`), as in the wallet page.
  keygen(seedHex, scope) {
    const w = this._load();
    const keySeed = seedHex && scope ? channelKeySeed(seedHex, scope) : seedHex;
    const identity = JSON.parse(keySeed ? w.wallet_keygen_seeded(keySeed) : w.wallet_keygen());
    this.hasSession = true;
    this._restoreVerifiedHead();
    if (this.deployment) this._bindDeployment();
    return identity;
  }
  // B-1b: `recipient` (the user's L1 address, 0x-hex) is REQUIRED - it becomes the slot's
  // cosigner-signed leaf-bound exit address (the delegate's only payout binding).
  genesisContribution(balance, recipient) {
    const amount = exactAmount(balance);
    return JSON.parse(this._load().wallet_genesis_contribution(amount, recipient));
  }
  // CO-SIGNER sessions only: the WASM refuses a full snapshot for a delegate slot.
  importChannel(snapshotJson, slot) {
    void slot; // the WASM wallet locates its own slot by key match
    this._bindDeployment();
    this._load().wallet_import_channel(JSON.stringify(snapshotJson));
    this._saveVerifiedHead();
  }
  // A delegate imports only its own slot view (relay /api/view): the signed header, its own row
  // and the row's Merkle path. Returns the balance report.
  // `evidence` (optional): the credit evidence records the relay served for this view
  // (/api/credit-evidence, see creditEvidenceRequest). The WASM adopts a credited cell only after
  // re-verifying them; without them it refuses the head and keeps the last one it verified.
  importView(viewJson, evidence) {
    const text = typeof viewJson === 'string' ? viewJson : JSON.stringify(viewJson);
    this._bindDeployment();
    const report = JSON.parse(this._load().wallet_import_view(text, evidenceText(evidence)));
    this._saveVerifiedHead();
    return report;
  }
  // Which records of `viewJson`'s cells this session has not verified yet: { channel, slot, need:
  // [{ tokenSlot, cell, count, from, query }] }. For each entry fetch
  // /api/credit-evidence?channel=<channel>&slot=<slot>&need=<query> and hand the concatenated
  // records to importView / finalize. `query` names the cell the session starts from (its
  // recorded cell, or none after a keygen without a stored record: the session then asks for
  // the evidence of its own last debit as well). Empty `need`: nothing to fetch.
  creditEvidenceRequest(viewJson) {
    const w = this._load();
    if (typeof w.wallet_credit_evidence_request !== 'function') {
      throw new Error('this WASM wallet build cannot verify the proofs of credits to its slot (wallet_credit_evidence_request is missing); rebuild it with hosting/build-wallet-node-wasm.sh');
    }
    const text = typeof viewJson === 'string' ? viewJson : JSON.stringify(viewJson);
    return JSON.parse(w.wallet_credit_evidence_request(text));
  }
  // Returns { slot, balance (token-0 scalar, wire compat), balances: [{tokenSlot, tokenIndex,
  // balance}], canSend, witnessTokenSlot, stateVersion } (multi-token §N).
  balance(slot) {
    void slot; // session-internal
    return JSON.parse(this._load().wallet_balance());
  }

  // Build the exact public claim + MLE/WHIR proof. The plonky2 claim circuit does not fit WASM,
  // so the WASM session checks the claim against finalizedContext (public manager state) and
  // exports a claim delegation, and a native prover on THIS host builds the artifact
  // (`claimProver`, default `channel_member prove-claim-delegation`). The Regev secret key
  // leaves the WASM session for that local prover only and never appears in the artifact.
  withdrawalClaim(finalizedContext, tokenSlot = 0) {
    const token = exactNumber(tokenSlot, 9, 'tokenSlot');
    const delegation = JSON.parse(
      this._load().wallet_claim_delegation(JSON.stringify(finalizedContext), token)
    );
    return (this.claimProver || proveClaimDelegationSync)(delegation);
  }

  // Own-tx proving (returns payloads to POST to the co-signer).
  // Multi-token (detail2 §N): every send-family wrapper takes an OPTIONAL trailing token
  // argument (undefined = the genesis token). Argument mapping FIXED to the actual
  // wasm-bindgen signatures (the previous wrappers passed extra positional args — senderSlot /
  // nonce / slot — that the generated JS silently dropped or, worse, shifted into the wrong
  // parameter): the sender slot and nonce are session-internal in wasm_wallet.rs.
  // wallet_send(recipient_json, amount: u64, token_slot?: u8). `recipient` is the recipient slot's
  // public record {slot, pkG, pkB, regevPk} (relay /api/member); a delegate holds no member list.
  // Returns the SLIM send payload.
  send(senderSlot, recipient, amount, nonceHex, tokenSlot) {
    void senderSlot; void nonceHex; // session-internal in the WASM wallet (kept for API compat)
    if (!recipient || typeof recipient !== 'object' || Array.isArray(recipient)) {
      throw new TypeError('recipientSlot: send needs the recipient slot record {slot, pkG, pkB, regevPk} from /api/member');
    }
    exactNumber(recipient.slot, MAX_SLOT_INDEX, 'recipientSlot');
    const value = exactAmount(amount);
    const token = optionalNumber(tokenSlot, 9, 'tokenSlot');
    const payload = JSON.parse(this._load().wallet_send(JSON.stringify(recipient), value, token));
    this._saveVerifiedHead();
    return payload;
  }
  // wallet_refresh(token_slot?: u8) — refreshes THIS session's own slot at the token position.
  refresh(slot, tokenSlot) {
    void slot; // session-internal
    const token = optionalNumber(tokenSlot, 9, 'tokenSlot');
    const payload = JSON.parse(this._load().wallet_refresh(token));
    this._saveVerifiedHead();
    return payload;
  }
  // wallet_send_inter_channel(..., token_index?: u32, base_nonce: u32)
  sendInterChannel(toChannel, toSlot, amount, destRecipientJson, tokenIndex, baseNonce) {
    const cursor = requiredBaseNonce(baseNonce, 'an inter-channel send');
    // Channel zero is the dummy and uint32::MAX is the reserved burn route; neither is an
    // ordinary channel destination. Actual registration/activeness remain checked in WASM.
    const destination = exactNumber(toChannel, 0xfffffffe, 'toChannel', 1);
    const recipient = exactNumber(toSlot, MAX_SLOT_INDEX, 'toSlot');
    const value = exactAmount(amount);
    const token = optionalNumber(tokenIndex, 0xffffffff, 'tokenIndex');
    const built = JSON.parse(
      this._load().wallet_send_inter_channel(
        destination, recipient, value, JSON.stringify(destRecipientJson), token, cursor
      )
    );
    this._saveVerifiedHead();
    return built;
  }
  // wallet_burn_send(amount, withdrawal_address_hex, token_index?: u32, base_nonce: u32)
  burnSend(amount, withdrawalAddrHex, tokenIndex, baseNonce) {
    const cursor = requiredBaseNonce(baseNonce, 'a burn');
    const value = exactAmount(amount);
    const token = optionalNumber(tokenIndex, 0xffffffff, 'tokenIndex');
    const built = JSON.parse(
      this._load().wallet_burn_send(value, withdrawalAddrHex, token, cursor)
    );
    this._saveVerifiedHead();
    return built;
  }

  // Adopt this wallet's slot view of a newer head (verifies the co-signatures and its own row).
  // Returns the new multi-token balance report.
  finalize(viewJson, evidence) {
    const text = typeof viewJson === 'string' ? viewJson : JSON.stringify(viewJson);
    const report = JSON.parse(this._load().wallet_finalize(text, evidenceText(evidence)));
    this._saveVerifiedHead();
    return report;
  }

  available() {
    try { this._load(); return true; } catch (e) { return false; }
  }
}

module.exports = { Wallet, channelKeySeed };
