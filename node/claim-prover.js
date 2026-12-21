'use strict';

// Delegated withdrawal-claim proving. The plonky2 claim circuit does not fit a WASM wallet
// (wasm32 addresses 4 GB; the native prover peaks above 30 GB), so the wallet exports a claim
// delegation (`wallet_claim_delegation`) and a native `channel_member prove-claim-delegation`
// builds the public artifact. The delegation holds the slot's Regev secret key: it is piped to
// the prover's stdin, never written to disk, put on a command line, or logged.

const path = require('path');
const { execFileSync, spawn } = require('child_process');

const MAX_ARTIFACT_BYTES = 64 * 1024 * 1024;
// A proof takes minutes (about 200 s measured); a prover that has not answered by then is killed.
const PROVER_TIMEOUT_MS = Number(process.env.INTMAX_CLAIM_PROVER_TIMEOUT_MS || 1_800_000);

function defaultBin() {
  return process.env.CHANNEL_MEMBER_BIN || path.join(__dirname, '..', 'target', 'release', 'channel_member');
}

function input(delegation) {
  if (!delegation || typeof delegation !== 'object' || Array.isArray(delegation)) {
    throw new Error('claim delegation must be a JSON object');
  }
  return JSON.stringify(delegation);
}

function proverError(stderr, fallback) {
  const lines = String(stderr || '').split('\n').map((l) => l.trim()).filter(Boolean);
  return new Error(lines.length ? lines[lines.length - 1] : fallback || 'claim prover failed');
}

function proveClaimDelegationSync(delegation, { bin = defaultBin(), timeout = PROVER_TIMEOUT_MS } = {}) {
  let stdout;
  try {
    stdout = execFileSync(bin, ['prove-claim-delegation'], {
      input: input(delegation), encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'],
      maxBuffer: MAX_ARTIFACT_BYTES, timeout, killSignal: 'SIGKILL',
    });
  } catch (error) {
    if (error && error.message === 'claim delegation must be a JSON object') throw error;
    throw proverError(error && error.stderr, error && error.signal ? 'claim prover timed out' : undefined);
  }
  return JSON.parse(stdout);
}

function proveClaimDelegation(delegation, { bin = defaultBin(), timeout = PROVER_TIMEOUT_MS } = {}) {
  const body = input(delegation);
  return new Promise((resolve, reject) => {
    const child = spawn(bin, ['prove-claim-delegation'], { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, timeout);
    // The prover dies with this process: a relay that is stopped leaves no orphan holding the key.
    const stop = () => child.kill('SIGKILL');
    process.once('exit', stop);
    child.stdout.setEncoding('utf8').on('data', (chunk) => {
      stdout += chunk;
      if (stdout.length > MAX_ARTIFACT_BYTES) child.kill('SIGKILL');
    });
    child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr = (stderr + chunk).slice(-8192); });
    child.stdin.on('error', () => {});
    child.on('error', (error) => { clearTimeout(timer); process.removeListener('exit', stop); reject(error); });
    child.on('close', (status) => {
      clearTimeout(timer);
      process.removeListener('exit', stop);
      try {
        if (timedOut) throw new Error('claim prover timed out');
        if (status !== 0) throw proverError(stderr);
        resolve(JSON.parse(stdout));
      } catch (error) {
        reject(error);
      }
    });
    child.stdin.end(body);
  });
}

module.exports = { proveClaimDelegation, proveClaimDelegationSync };
