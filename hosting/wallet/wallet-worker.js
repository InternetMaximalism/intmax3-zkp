// Web Worker for the browser wallet: initializes the wasm module + the wasm-bindgen-rayon thread
// pool (multithreaded proving), then dispatches wallet_* calls. Mirrors test-worker.js's init.
import { createSignatureReleaseGate } from './signature-release-ledger.mjs';
let wasm = null;
let signerPkG = null;
const signatureRelease = createSignatureReleaseGate();
let operationQueue = Promise.resolve();

function post(type, payload) {
  self.postMessage({ type, ...payload });
}

// Forward console output to the page log.
for (const level of ['log', 'warn', 'error']) {
  const orig = console[level].bind(console);
  console[level] = (...a) => {
    orig(...a);
    post('log', { level, message: a.map(String).join(' ') });
  };
}

async function init(threads) {
  post('progress', { msg: 'downloading prover (wasm)…' });
  wasm = await import('/pkg/intmax3_zkp.js');
  await wasm.default();
  const n = threads || navigator.hardwareConcurrency || 4;
  post('progress', { msg: `starting ${n} prover threads…` });
  await wasm.initThreadPool(n);
  post('ready', { threads: n });
}

// LOCAL token slot (multitoken §N): the wasm arg is `Option<u8>`, so `undefined`/omitted means the
// GENESIS position 0 — that is the back-compat default every pre-multitoken caller relies on.
// SECURITY: validate here rather than letting a non-integer reach wasm-bindgen. The generated glue
// writes the value as a u8, which would TRUNCATE 1.9 to 1 — i.e. silently debit a different token
// position than the caller named. Fail closed instead.
function tokenSlotArg(v) {
  if (v === undefined || v === null) return undefined;
  if (!Number.isInteger(v) || v < 0 || v > 255) throw new Error('invalid token slot: ' + String(v));
  return v;
}

function claimTokenSlot(v) {
  if (!Number.isInteger(v) || v < 0 || v > 9) throw new Error('claim token slot must be an integer in 0..9');
  return v;
}

// Map worker actions to wasm entry points. Each returns a JSON string (or void).
const CALLS = {
  keygen: () => wasm.wallet_keygen(),
  keygenSeeded: (a) => wasm.wallet_keygen_seeded(a.seed),
  // B-1b: `recipient` (the user's L1/MetaMask address) is REQUIRED - it becomes the slot's
  // cosigner-signed leaf-bound exit address (the delegate's only payout binding).
  genesisContribution: (a) => wasm.wallet_genesis_contribution(BigInt(a.balance), a.recipient),
  // hunt-2 T1-7: bind this session to one deployment (L1 chain id + IntmaxRollup address) before
  // a genesis signature. The page passes the values it verified with its own L1 provider, never
  // ones read from the state it is about to have signed. After an import the session is already
  // pinned to the deployment of its first verified head.
  setDeployment: (a) => {
    // A wasm package built before the deployment binding has no such export: say so, instead of
    // "wasm.wallet_set_deployment is not a function", and never import a view unbound.
    if (typeof wasm.wallet_set_deployment !== 'function') {
      throw new Error('this wallet build (pkg/) cannot bind its session to a deployment (wallet_set_deployment is missing); rebuild and redeploy the wasm package');
    }
    return wasm.wallet_set_deployment(String(a.chainId), a.rollup);
  },
  signState: (a) => wasm.wallet_sign_state(a.slot, a.stateJson),
  // Co-signer sessions only: the wasm refuses a full snapshot for a delegate slot.
  importChannel: (a) => wasm.wallet_import_channel(a.snapshotJson),
  // A delegate imports only its own slot view (signed header + own row + Merkle path).
  // `evidenceJson` (optional): the credit evidence the relay served for this view
  // (/api/credit-evidence), which the wasm re-verifies before it accepts a credited cell.
  importView: (a) => wasm.wallet_import_view(a.viewJson, a.evidenceJson),
  // Which records of this view's cells the session has not verified yet: { channel, slot, need: [{
  // tokenSlot, cell, count, from, query }] } (empty `need`: nothing to fetch). `query` is the
  // `need=` value for /api/credit-evidence; it names the cell the session starts from.
  creditEvidenceRequest: (a) => {
    if (typeof wasm.wallet_credit_evidence_request !== 'function') {
      throw new Error('this wallet build (pkg/) cannot verify the proofs of credits to its slot (wallet_credit_evidence_request is missing); rebuild and redeploy the wasm package');
    }
    return wasm.wallet_credit_evidence_request(a.viewJson);
  },
  balance: () => wasm.wallet_balance(),
  // `recipientJson` = the recipient slot's public record from /api/member: {slot, pkG, pkB, regevPk}.
  send: (a) => wasm.wallet_send(a.recipientJson, BigInt(a.amount), tokenSlotArg(a.tokenSlot)),
  slimWire: (a) => wasm.wallet_slim_send_wire(a.payloadJson),
  sendInterChannel: (a) => wasm.wallet_send_inter_channel(
    a.toChannel, a.toSlot, BigInt(a.amount), a.destRecipientJson, a.tokenIndex, a.baseNonce
  ),
  burnSend: (a) => wasm.wallet_burn_send(
    BigInt(a.amount), a.withdrawalAddress, a.tokenIndex, a.baseNonce
  ),
  refresh: (a) => wasm.wallet_refresh(tokenSlotArg(a.tokenSlot)),
  cosign: (a) => wasm.wallet_cosign(a.payloadJson),
  finalize: (a) => wasm.wallet_finalize(a.viewJson, a.evidenceJson),
  finalizeState: (a) => wasm.wallet_finalize_state(a.stateJson),
  // In-WASM claim proving: returns only the public claim tuple and its self-verified proof. The
  // claim circuit does not fit wasm32, so the page uses `claimDelegation` instead.
  withdrawalClaim: (a) => wasm.wallet_withdrawal_claim(
    a.finalizedContextJson, claimTokenSlot(a.tokenSlot)
  ),
  // The claim delegation for a prover the user chose. It contains this slot's Regev SECRET key:
  // the prover can read this slot's amounts, and cannot move funds.
  claimDelegation: (a) => wasm.wallet_claim_delegation(
    a.finalizedContextJson, claimTokenSlot(a.tokenSlot)
  ),
  // The session's own record of the cells it verified and the ciphertexts it built (JSON text,
  // 'null' before the first import). The page persists it and hands it back after a reload: a
  // claim decrypts only a cell this record accounts for.
  verifiedHead: () => {
    if (typeof wasm.wallet_verified_head !== 'function') {
      throw new Error('this wallet build (pkg/) keeps no record of the cells it verified (wallet_verified_head is missing); rebuild and redeploy the wasm package');
    }
    return wasm.wallet_verified_head();
  },
  restoreVerifiedHead: (a) => wasm.wallet_restore_verified_head(a.recordJson),
};

async function dispatch(e) {
  const request = e.data || {};
  const { action } = request;
  try {
    if (action === 'init') {
      await init(request.threads);
      return;
    }
    if (!wasm) throw new Error('wasm not initialized');
    const fn = CALLS[action];
    if (!fn) throw new Error('unknown action: ' + action);
    const t0 = performance.now();
    const wasmResult = await fn(request);
    if (action === 'keygen' || action === 'keygenSeeded') {
      const identity = JSON.parse(wasmResult);
      if (!/^0x[0-9a-fA-F]{64}$/.test(identity.pkG || '')) throw new Error('wallet returned an invalid signer identity');
      signerPkG = identity.pkG.toLowerCase();
    }
    // No own channel-state signature crosses postMessage before the strict durable predecessor
    // decision commits. Ordinary delegate proposals are unsigned and need no storage round trip.
    const result = await signatureRelease.release({ action, input: request, result: wasmResult, signerPkG });
    const ms = (performance.now() - t0).toFixed(0);
    post('result', { action, _callId: request._callId, result: result ?? '', ms });
  } catch (err) {
    post('error', { action, _callId: request._callId, message: String((err && err.message) || err) });
  }
}

self.onmessage = (e) => {
  // Keep session identity/head changes behind an in-flight signature release; IndexedDB also
  // serializes independent workers/tabs sharing this origin and restored signing identity.
  operationQueue = operationQueue.then(() => dispatch(e));
};
