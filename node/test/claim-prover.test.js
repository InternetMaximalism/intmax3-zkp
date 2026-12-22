'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { proveClaimDelegation, proveClaimDelegationSync } = require('../claim-prover');

// A stand-in prover binary: records what it was given, then writes an artifact or fails.
function fakeBin(directory, body) {
  const bin = path.join(directory, 'prover.sh');
  fs.writeFileSync(bin, `#!/bin/sh\n${body}\n`, { mode: 0o700 });
  return bin;
}

test('the prover receives the delegation on stdin only: no file, no argument', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'intmax-claim-prover-test-'));
  try {
    const seen = path.join(directory, 'seen');
    const bin = fakeBin(directory, [
      `echo "$#:$*" > ${seen}.args`,
      `cat > ${seen}.json`,
      `printf '{"claim":{"amount":"9"},"mleProof":{}}'`,
    ].join('\n'));
    const delegation = { format: 1, regevSk: [1, -1], tokenSlot: 0 };
    const before = fs.readdirSync(os.tmpdir()).filter((name) => name.startsWith('intmax-claim-')
      && !name.startsWith('intmax-claim-prover-test-'));
    for (const prove of [proveClaimDelegationSync, proveClaimDelegation]) {
      const artifact = await prove(delegation, { bin });
      assert.deepEqual(artifact, { claim: { amount: '9' }, mleProof: {} });
      assert.equal(fs.readFileSync(`${seen}.args`, 'utf8').trim(), '1:prove-claim-delegation');
      assert.deepEqual(JSON.parse(fs.readFileSync(`${seen}.json`, 'utf8')), delegation);
    }
    assert.deepEqual(fs.readdirSync(os.tmpdir()).filter((name) => name.startsWith('intmax-claim-')
      && !name.startsWith('intmax-claim-prover-test-')), before, 'nothing is staged on disk');
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test('a prover failure reports its last line; a hung prover is killed', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'intmax-claim-prover-test-'));
  try {
    const bin = fakeBin(directory, `cat > /dev/null\necho 'noise' >&2\necho 'nothing to claim' >&2\nexit 1`);
    assert.throws(() => proveClaimDelegationSync({ format: 1 }, { bin }), /^Error: nothing to claim$/);
    await assert.rejects(proveClaimDelegation({ format: 1 }, { bin }), /^Error: nothing to claim$/);
    assert.throws(() => proveClaimDelegationSync(null, { bin }), /must be a JSON object/);
    const hung = fakeBin(directory, 'cat > /dev/null\nexec sleep 30');
    const started = Date.now();
    await assert.rejects(proveClaimDelegation({ format: 1 }, { bin: hung, timeout: 300 }), /timed out/);
    assert.throws(() => proveClaimDelegationSync({ format: 1 }, { bin: hung, timeout: 300 }), /timed out/);
    assert.ok(Date.now() - started < 10_000);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
