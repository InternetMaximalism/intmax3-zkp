'use strict';
// Cell evidence a co-signer host retained when it signed a transition that changed a DELEGATE
// slot's cell (channel_member writes one record per change into <channel dir>/credit_evidence/,
// src/slot_view.rs `CreditRecord`): a credit (`ordinal` >= 1: the sender's proof, or the deposit),
// or the slot holder's own debit / refresh (`ordinal` 0: the holder's own proof, which replaced
// the cell). A delegate wallet adopts a head only after re-verifying the evidence of every change
// it has not verified itself, so the host serves it next to the slot view.
//
// A record is addressed by the cell it produced: <slot>_<tokenSlot>_<cellAfter digest>.json, and
// names the cell it was applied to (`cellBefore`). The walk below follows `cellBefore` back from
// the cell the wallet was shown. A debit record of an in-channel transfer whose credit record
// this host also holds stores `evidenceOf: <that file>` instead of a second copy of the proof.
// Records are written once (tmp + rename) and never rewritten, so no lock is needed to read them.
const fs = require('fs');
const path = require('path');

const DIRECTORY = 'credit_evidence';
// MAX_HOMO_ADDS_BEFORE_REFRESH: a cell never carries more credits than this.
const MAX_CREDITS_PER_CELL = 64;
const MAX_TOKEN_SLOT = 9;
// Longest history served for one token slot in one request (a record is about 0.6 MB).
const MAX_RECORDS_PER_NEED = 128;
const DIGEST_RE = /^0x[0-9a-f]{64}$/;

function badRequest(message) { return Object.assign(new Error(message), { status: 400 }); }

// "<tokenSlot>:<cell digest>:<count>[:<from>][,...]" -> [{ tokenSlot, cell, count, from }]
// Three fields: exactly the last `count` credits of the cell. Four fields: walk back from the
// cell until a digest listed in <from> (digests joined by '.') is reached; with <from> = '-' (a
// wallet that holds no record of the slot) until the newest record that replaced the cell and
// names its token position (an own send, inter-channel send or burn), inclusive. The first
// `count` records must be held; after them the walk ends quietly where this host holds nothing.
function parseNeed(raw) {
  const text = String(raw ?? '');
  if (!text) throw badRequest('need=<tokenSlot>:<cell digest>:<count>[:<from>][,...] is required');
  const seen = new Set();
  return text.split(',').map((item) => {
    const m = /^(\d{1,2}):(0x[0-9a-fA-F]{64}):(\d{1,2})(?::(-|0x[0-9a-fA-F]{64}(?:\.0x[0-9a-fA-F]{64}){0,64}))?$/.exec(item);
    if (!m) throw badRequest('need entries are <tokenSlot>:<cell digest>:<count>[:<from>]');
    const tokenSlot = Number(m[1]), cell = m[2].toLowerCase(), count = Number(m[3]);
    const from = m[4] === undefined ? null : (m[4] === '-' ? [] : m[4].toLowerCase().split('.'));
    if (tokenSlot > MAX_TOKEN_SLOT) throw badRequest('tokenSlot out of range');
    if (count > MAX_CREDITS_PER_CELL || (count < 1 && from === null)) throw badRequest('count must be 1..' + MAX_CREDITS_PER_CELL);
    if (seen.has(tokenSlot)) throw badRequest('one need entry per token slot');
    seen.add(tokenSlot);
    return { tokenSlot, cell, count, from };
  });
}

function recordPath(channelDir, slot, tokenSlot, cell) {
  if (!DIGEST_RE.test(cell)) throw badRequest('cell digest must be 0x + 64 lowercase hex');
  return path.join(channelDir, DIRECTORY, `${slot}_${tokenSlot}_${cell.slice(2)}.json`);
}

const RECORD_FILE_RE = /^\d{1,7}_\d{1,2}_[0-9a-f]{64}\.json$/;

// One record as { record, text }, or null when this host does not hold it. A record that points
// at the evidence of another record (`evidenceOf`) is served with that evidence in place.
function loadRecord(channelDir, slot, tokenSlot, cell) {
  let text;
  try { text = fs.readFileSync(recordPath(channelDir, slot, tokenSlot, cell), 'utf8'); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  let record = JSON.parse(text);
  if (record.slot !== slot || record.tokenSlot !== tokenSlot
      || String(record.cellAfter).toLowerCase() !== cell
      || !DIGEST_RE.test(String(record.cellBefore).toLowerCase())) {
    throw new Error(`credit evidence record for cell ${cell} is not the record it is filed as`);
  }
  if (record.evidenceOf !== undefined) {
    if (!RECORD_FILE_RE.test(String(record.evidenceOf))) throw new Error(`credit evidence record for cell ${cell} points outside the store`);
    const { evidenceOf, ...rest } = record;
    let other;
    try { other = JSON.parse(fs.readFileSync(path.join(channelDir, DIRECTORY, evidenceOf), 'utf8')); }
    catch (error) { if (error.code === 'ENOENT') return null; throw error; }
    record = { ...rest, evidence: other.evidence };
    text = JSON.stringify(record);
  }
  return { record, text };
}

// The JSON text of the requested records as one array, newest first per token slot.
// 404 when this host does not hold a record the request requires: the wallet then keeps its last
// verified head and does not adopt the newer one.
function readCreditEvidence(channelDir, slot, needRaw) {
  if (!Number.isInteger(slot) || slot < 0) throw badRequest('slot must be a non-negative integer');
  const texts = [];
  for (const { tokenSlot, cell: start, count, from } of parseNeed(needRaw)) {
    let cell = start;
    for (let i = 0; ; i++) {
      if (from === null ? i >= count : from.includes(cell)) break;
      if (i >= MAX_RECORDS_PER_NEED) {
        throw Object.assign(new Error(
          `the history of slot ${slot}, token slot ${tokenSlot} back to the requested cell is longer than ${MAX_RECORDS_PER_NEED} records`
        ), { status: 400, code: 'CREDIT_EVIDENCE_CHAIN_TOO_LONG' });
      }
      const loaded = loadRecord(channelDir, slot, tokenSlot, cell);
      if (!loaded) {
        if (i >= count) break;
        throw Object.assign(new Error(
          `this host holds no credit evidence for slot ${slot}, token slot ${tokenSlot}, cell ${cell}`
        ), { status: 404, code: 'CREDIT_EVIDENCE_NOT_HELD' });
      }
      texts.push(loaded.text);
      const { record } = loaded;
      // No record of the slot: the newest own debit that names its token position is the base
      // such a wallet accepts (src/slot_view.rs `VerifiedHead::advance`); a refresh names none.
      if (from !== null && from.length === 0 && record.ordinal === 0
          && record.evidence && record.evidence.kind !== 'refresh') break;
      cell = String(record.cellBefore).toLowerCase();
    }
  }
  return '[' + texts.join(',') + ']';
}

// What a client appends to /api/credit-evidence for the wasm's request
// (`wallet_credit_evidence_request`): one query per token slot keeps a response to one cell. The
// wasm states each entry's query itself (`query`); an entry without one is the three-field form.
function needQueries(request) {
  return (request && Array.isArray(request.need) ? request.need : [])
    .map((n) => (typeof n.query === 'string' && n.query
      ? n.query : `${Number(n.tokenSlot)}:${String(n.cell).toLowerCase()}:${Number(n.count)}`));
}

module.exports = { DIRECTORY, MAX_CREDITS_PER_CELL, MAX_RECORDS_PER_NEED, parseNeed, readCreditEvidence, needQueries };
