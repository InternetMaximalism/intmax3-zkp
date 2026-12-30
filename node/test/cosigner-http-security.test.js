'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  isLoopbackHost,
  resolveHttpSecurity,
  bearerAuthorized,
  jsonContentType,
  DEFAULT_COSIGNER_BODY_LIMIT,
} = require('../cosigner');
const { actionIdFrom, actionFile } = require('../cosigner/branches/cosign');
const { ApiClient } = require('../common/api-client');

test('co-signer HTTP defaults to loopback with a bounded body', () => {
  const resolved = resolveHttpSecurity({}, {});
  assert.equal(resolved.host, '127.0.0.1');
  assert.equal(resolved.bearerToken, '');
  assert.equal(resolved.maxBodyBytes, DEFAULT_COSIGNER_BODY_LIMIT);
  assert.equal(isLoopbackHost('::1'), true);
  assert.equal(isLoopbackHost('[::1]'), true);
  assert.equal(isLoopbackHost('0.0.0.0'), false);
});

test('a remotely bound signing oracle refuses to start without a strong bearer token', () => {
  assert.throws(
    () => resolveHttpSecurity({ cosignerHost: '0.0.0.0' }, {}),
    /requires INTMAX_COSIGNER_BEARER_TOKEN/,
  );
  assert.throws(
    () => resolveHttpSecurity({ cosignerHost: '10.0.0.8' }, { INTMAX_COSIGNER_BEARER_TOKEN: 'short' }),
    /requires INTMAX_COSIGNER_BEARER_TOKEN/,
  );
  const token = 't'.repeat(32);
  assert.equal(
    resolveHttpSecurity(
      { cosignerHost: '10.0.0.8', cosignerMaxBodyBytes: 4096 },
      { INTMAX_COSIGNER_BEARER_TOKEN: token },
    ).bearerToken,
    token,
  );
});

test('bearer comparison is exact and action artifacts are request-scoped', () => {
  const token = 's'.repeat(32);
  assert.equal(bearerAuthorized(`Bearer ${token}`, token), true);
  assert.equal(bearerAuthorized(`Bearer ${token}x`, token), false);
  assert.equal(bearerAuthorized('', token), false);

  const a = actionIdFrom('inter', `0x${'11'.repeat(32)}`);
  const b = actionIdFrom('inter', `0x${'22'.repeat(32)}`);
  const aFile = actionFile(a, 'inter-descriptor');
  const bFile = actionFile(b, 'inter-descriptor');
  assert.notEqual(aFile, bFile);
  assert.match(aFile, /^inter-descriptor-[0-9a-f]{32}\.json$/);
  assert.throws(() => actionFile(a, '../escape'), /invalid action-scoped artifact/);
});

test('ApiClient sends the configured co-signer bearer without putting it in the URL/body', async () => {
  const oldFetch = global.fetch;
  let observed;
  global.fetch = async (url, options) => {
    observed = { url, options };
    return { ok: true, status: 200, text: async () => '{}' };
  };
  try {
    const client = new ApiClient({
      baseUrl: 'http://127.0.0.1:8200',
      bearerToken: 'z'.repeat(32),
      maxRetries: 0,
    });
    await client.cosign(7, { value: 1 });
    assert.equal(observed.options.headers.authorization, `Bearer ${'z'.repeat(32)}`);
    assert.equal(observed.url.includes('zzzz'), false);
    assert.deepEqual(JSON.parse(observed.options.body), { value: 1 });
  } finally {
    global.fetch = oldFetch;
  }
});


// hunt-3 H5-11: a "simple" cross-origin POST (no preflight) must not reach a signing route.
test('the co-signer accepts a POST only as application/json, and its own client sends that', async () => {
  for (const ok of ['application/json', 'application/json; charset=utf-8', 'APPLICATION/JSON']) assert.equal(jsonContentType(ok), true, ok);
  for (const no of [undefined, '', 'text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x', 'application/jsonp', 'text/plain; application/json']) {
    assert.equal(jsonContentType(no), false, String(no));
  }
  const source = require('node:fs').readFileSync(require.resolve('../cosigner/index.js'), 'utf8');
  const auth = source.indexOf("res.writeHead(401).end(JSON.stringify({ error: 'unauthorized' }))");
  const gate = source.indexOf("if (expectedMethod === 'POST' && !jsonContentType(req.headers['content-type'])) {");
  const read = source.indexOf("req.on('data'");
  assert.ok(auth > 0 && gate > auth && read > gate, 'checked before any body byte is read');
  assert.match(source.slice(gate, gate + 200), /res\.writeHead\(415\)/);
  const oldFetch = global.fetch;
  let headers;
  global.fetch = async (_url, options) => { headers = options.headers; return { ok: true, status: 200, text: async () => '{}' }; };
  try {
    const client = new ApiClient({ baseUrl: 'http://127.0.0.1:8200', maxRetries: 0 });
    for (const send of [() => client.cosign(7, { a: 1 }), () => client.cosignRefresh(7, { a: 1 }), () => client.interChannelSend(7, { a: 1 }), () => client.burnCosign(7, { a: 1 }), () => client.closeClaim(7, { a: 1 })]) {
      await send();
      assert.equal(jsonContentType(headers['content-type']), true);
    }
  } finally { global.fetch = oldFetch; }
});
