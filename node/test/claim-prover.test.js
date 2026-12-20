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

test('the prover receives the delegation in a private file that is removed afterwards', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'intmax-claim-prover-test-'));
  try {
    const seen = path.join(directory, 'seen');
    const bin = fakeBin(directory, [
      `echo "$1" > ${seen}.cmd`,
      `echo "$2" > ${seen}.path`,
      `stat -f '%Lp' "$2" > ${seen}.mode 2>/dev/null || stat -c '%a' "$2" > ${seen}.mode`,
      `cp "$2" ${seen}.json`,
      `echo '{"claim":{"amount":"9"},"mleProof":{}}' > "$3"`,
    ].join('\n'));
    const delegation = { format: 1, regevSk: [1, -1], tokenSlot: 0 };
    for (const prove of [proveClaimDelegationSync, proveClaimDelegation]) {
      const artifact = await prove(delegation, { bin });
      assert.deepEqual(artifact, { claim: { amount: '9' }, mleProof: {} });
      assert.equal(fs.readFileSync(`${seen}.cmd`, 'utf8').trim(), 'prove-claim-delegation');
      assert.equal(fs.readFileSync(`${seen}.mode`, 'utf8').trim(), '600');
      assert.deepEqual(JSON.parse(fs.readFileSync(`${seen}.json`, 'utf8')), delegation);
      const staged = fs.readFileSync(`${seen}.path`, 'utf8').trim();
      assert.equal(fs.existsSync(path.dirname(staged)), false, 'the staged secret is removed');
    }
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test('a prover failure reports its last line and still removes the staged secret', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'intmax-claim-prover-test-'));
  try {
    const seen = path.join(directory, 'seen.path');
    const bin = fakeBin(directory, `echo "$2" > ${seen}\necho 'noise' >&2\necho 'nothing to claim' >&2\nexit 1`);
    assert.throws(() => proveClaimDelegationSync({ format: 1 }, { bin }), /^Error: nothing to claim$/);
    assert.equal(fs.existsSync(path.dirname(fs.readFileSync(seen, 'utf8').trim())), false);
    await assert.rejects(proveClaimDelegation({ format: 1 }, { bin }), /^Error: nothing to claim$/);
    assert.equal(fs.existsSync(path.dirname(fs.readFileSync(seen, 'utf8').trim())), false);
    assert.throws(() => proveClaimDelegationSync(null, { bin }), /must be a JSON object/);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
