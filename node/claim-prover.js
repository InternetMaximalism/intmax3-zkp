'use strict';

// Delegated withdrawal-claim proving. The plonky2 claim circuit does not fit a WASM wallet
// (wasm32 addresses 4 GB; the native prover peaks above 30 GB), so the wallet exports a claim
// delegation (`wallet_claim_delegation`) and a native `channel_member prove-claim-delegation`
// builds the public artifact. The delegation holds the slot's Regev secret key: it is written
// only to a private file that is removed when the prover exits, and never logged.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawn } = require('child_process');

function defaultBin() {
  return process.env.CHANNEL_MEMBER_BIN || path.join(__dirname, '..', 'target', 'release', 'channel_member');
}

function stage(delegation) {
  if (!delegation || typeof delegation !== 'object' || Array.isArray(delegation)) {
    throw new Error('claim delegation must be a JSON object');
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'intmax-claim-'));
  fs.chmodSync(dir, 0o700);
  const input = path.join(dir, 'delegation.json');
  fs.writeFileSync(input, JSON.stringify(delegation), { mode: 0o600, flag: 'wx' });
  return { dir, input, output: path.join(dir, 'artifact.json') };
}

function proverError(stderr) {
  const lines = String(stderr || '').split('\n').map((l) => l.trim()).filter(Boolean);
  return new Error(lines.length ? lines[lines.length - 1] : 'claim prover failed');
}

function proveClaimDelegationSync(delegation, { bin = defaultBin() } = {}) {
  const files = stage(delegation);
  try {
    try {
      execFileSync(bin, ['prove-claim-delegation', files.input, files.output], { stdio: ['ignore', 'ignore', 'pipe'] });
    } catch (error) {
      throw proverError(error && error.stderr);
    }
    return JSON.parse(fs.readFileSync(files.output, 'utf8'));
  } finally {
    fs.rmSync(files.dir, { recursive: true, force: true });
  }
}

function proveClaimDelegation(delegation, { bin = defaultBin() } = {}) {
  const files = stage(delegation);
  return new Promise((resolve, reject) => {
    const child = spawn(bin, ['prove-claim-delegation', files.input, files.output], { stdio: ['ignore', 'ignore', 'pipe'] });
    let stderr = '';
    child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr = (stderr + chunk).slice(-8192); });
    child.on('error', reject);
    child.on('close', (status) => {
      try {
        if (status !== 0) throw proverError(stderr);
        resolve(JSON.parse(fs.readFileSync(files.output, 'utf8')));
      } catch (error) {
        reject(error);
      }
    });
  }).finally(() => fs.rmSync(files.dir, { recursive: true, force: true }));
}

module.exports = { proveClaimDelegation, proveClaimDelegationSync };
