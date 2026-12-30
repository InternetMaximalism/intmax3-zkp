'use strict';
// Response security headers of the wallet relays (hunt-3 H5-11). The wallet origin keeps the
// recovery seed in localStorage and every page sink is text-only; these headers are the second
// line behind that:
//
//   Content-Security-Policy   scripts: this origin's files, the page's OWN inline scripts (each
//                             named by its sha256, read from the served HTML files) and wasm
//                             compilation; no eval, no other inline script, no other origin.
//                             Network: this origin only (the wallet extension talks to the chain
//                             itself). Never framed, no plugins, no <base>, no form posts.
//                             Workers: this origin's files and the prover pool's blob: workers.
//   X-Content-Type-Options    nosniff
//   X-Frame-Options           DENY (for browsers that predate frame-ancestors)
//
// Inline <style> blocks and style="" attributes are allowed: the page uses both.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const INLINE_SCRIPT = /<script(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)<\/script>/gi;

// The CSP source of every inline script of `html`, as the browser hashes it (the element's text).
function inlineScriptSources(html) {
  const out = [];
  for (const match of String(html).matchAll(INLINE_SCRIPT)) {
    if (match[1].trim()) out.push(`'sha256-${crypto.createHash('sha256').update(match[1], 'utf8').digest('base64')}'`);
  }
  return out;
}

// `publicDir()` names the directory whose top-level *.html files are served. Each file is read
// again only when its size or modification time changed, so an edited page keeps loading.
function securityHeaders(publicDir) {
  const cache = new Map(); // file -> { stamp, sources }
  function pageScriptSources() {
    const dir = publicDir(), sources = [];
    let names = [];
    try { names = fs.readdirSync(dir); } catch (e) { return sources; }
    for (const name of names.sort()) {
      if (!name.endsWith('.html')) continue;
      const file = path.join(dir, name);
      try {
        const stat = fs.statSync(file), stamp = `${stat.mtimeMs}:${stat.size}`;
        let entry = cache.get(file);
        if (!entry || entry.stamp !== stamp) cache.set(file, entry = { stamp, sources: inlineScriptSources(fs.readFileSync(file, 'utf8')) });
        sources.push(...entry.sources);
      } catch (e) { /* unreadable page: its inline scripts stay blocked */ }
    }
    return sources;
  }
  return (req, res, next) => {
    res.setHeader('Content-Security-Policy', [
      "default-src 'self'",
      `script-src 'self' 'wasm-unsafe-eval' ${[...new Set(pageScriptSources())].join(' ')}`.trim(),
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      "connect-src 'self'",
      // blob: — the wasm thread pool (wasm-bindgen-rayon) starts its helper workers from blob URLs;
      // without it the prover never leaves "starting N prover threads" (seen in a browser).
      "worker-src 'self' blob:",
      "object-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
    ].join('; '));
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    next();
  };
}

module.exports = { securityHeaders, inlineScriptSources };
