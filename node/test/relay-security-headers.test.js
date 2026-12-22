'use strict';
// hunt-3 H5-11: both relays answer with a Content-Security-Policy that admits exactly the page's
// own scripts (this origin's files, its inline scripts by hash, wasm), nosniff, and no framing.
// The policy was also loaded in a real browser against wallet-live.html and wallet.html (page
// "ready", 18 prover threads, no violation) on 2026-12-19; this test pins what was loaded.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), crypto = require('node:crypto');
const { securityHeaders, inlineScriptSources } = require('../../hosting/wallet/security-headers');
const WALLET = path.join(__dirname, '../../hosting/wallet');

function headersFor(dir) {
  const headers = {};
  let passed = false;
  securityHeaders(() => dir)({}, { setHeader: (name, value) => { headers[name] = value; } }, () => { passed = true; });
  assert.equal(passed, true);
  return headers;
}
const directive = (csp, name) => csp.split('; ').find((d) => d.startsWith(name + ' '));

test('the policy names every inline script of the shipped pages by hash, and no unsafe script source', () => {
  const csp = headersFor(WALLET)['Content-Security-Policy'];
  const scripts = directive(csp, 'script-src');
  for (const page of ['wallet-live.html', 'wallet.html']) {
    const html = fs.readFileSync(path.join(WALLET, page), 'utf8');
    // Independently of the module: the text between an inline <script …> and its </script>.
    const bodies = html.split(/<script(?![^>]*\ssrc=)[^>]*>/).slice(1).map((rest) => rest.slice(0, rest.indexOf('</script>')));
    assert.ok(bodies.length >= 1, page);
    for (const body of bodies) {
      assert.ok(scripts.includes(`'sha256-${crypto.createHash('sha256').update(body, 'utf8').digest('base64')}'`), `${page}: inline script is allowed`);
    }
  }
  assert.match(scripts, /^script-src 'self' 'wasm-unsafe-eval' 'sha256-/);
  assert.equal(/unsafe-inline|unsafe-eval'|\*|https?:|data:|blob:/.test(scripts.replace("'wasm-unsafe-eval'", '')), false, scripts);
  // What the page loads besides: same-origin files, the module worker and the prover pool's blob
  // workers, same-origin fetches; inline styles (a <style> block and style="" attributes).
  assert.equal(directive(csp, 'default-src'), "default-src 'self'");
  assert.equal(directive(csp, 'connect-src'), "connect-src 'self'");
  assert.equal(directive(csp, 'worker-src'), "worker-src 'self' blob:");
  assert.equal(directive(csp, 'style-src'), "style-src 'self' 'unsafe-inline'");
  for (const fixed of ["object-src 'none'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'"]) assert.ok(csp.split('; ').includes(fixed), fixed);
});

test('nosniff and no framing are always set', () => {
  const headers = headersFor(WALLET);
  assert.equal(headers['X-Content-Type-Options'], 'nosniff');
  assert.equal(headers['X-Frame-Options'], 'DENY');
});

test('an injected inline script is not in the policy; an edited page is picked up without a restart', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'csp-'));
  try {
    const page = path.join(dir, 'index.html');
    fs.writeFileSync(page, '<html><script src="./a.js"></script><script type="module">let a = 1;</script></html>');
    const middleware = securityHeaders(() => dir);
    const read = () => { const h = {}; middleware({}, { setHeader: (n, v) => { h[n] = v; } }, () => {}); return h['Content-Security-Policy']; };
    const first = read();
    assert.deepEqual(inlineScriptSources('<script type="module">let a = 1;</script>'), [first.match(/'sha256-[^']+'/)[0]]);
    assert.equal(first.match(/'sha256-/g).length, 1, 'the external script needs no hash');
    assert.equal(first.includes(inlineScriptSources('<script>alert(1)</script>')[0]), false);
    fs.writeFileSync(page, '<html><script type="module">let a = 22;</script></html>');
    fs.utimesSync(page, new Date(), new Date(Date.now() + 5000));
    const second = read();
    assert.notEqual(second, first);
    assert.ok(second.includes(inlineScriptSources('<script>let a = 22;</script>')[0]));
    // No readable directory: a policy without inline scripts, never an open one.
    assert.match(headersFor(path.join(dir, 'missing'))['Content-Security-Policy'], /script-src 'self' 'wasm-unsafe-eval';/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('both relays install the headers before any route or static file', () => {
  for (const [file, dir] of [['wallet-relay.js', '() => PUBLIC_DIR || ROOT'], ['wallet-relay-ec2.js', '() => PUBLIC']]) {
    const source = fs.readFileSync(path.join(WALLET, file), 'utf8');
    const at = source.indexOf(`app.use(require('./security-headers').securityHeaders(${dir}));`);
    assert.ok(at > 0, file);
    for (const later of ["app.get('/api/channels'", 'express.static(']) assert.ok(source.indexOf(later) > at, `${file}: before ${later}`);
  }
});
