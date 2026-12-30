'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function readTicketsFile(file) {
  let raw;
  try { raw = fs.readFileSync(file, 'utf8'); }
  catch (error) { if (error.code === 'ENOENT') return []; throw error; }
  const tickets = JSON.parse(raw);
  if (!Array.isArray(tickets) || tickets.some(t => !t || typeof t.id !== 'string'
      || typeof t.type !== 'string' || typeof t.status !== 'string'
      || !t.params || typeof t.params !== 'object' || Array.isArray(t.params))) {
    throw new Error('Saved operation records are invalid; refusing to start another operation.');
  }
  return tickets;
}

function writeTicketsFile(file, tickets) {
  const temp = file + '.' + crypto.randomUUID() + '.tmp';
  let fd;
  try {
    fd = fs.openSync(temp, 'wx', 0o600);
    fs.writeFileSync(fd, JSON.stringify(tickets, null, 2));
    fs.fsyncSync(fd); fs.closeSync(fd); fd = undefined;
    fs.renameSync(temp, file);
    const dir = fs.openSync(path.dirname(file), 'r');
    try { fs.fsyncSync(dir); } finally { fs.closeSync(dir); }
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
    fs.rmSync(temp, {force:true});
  }
}

// A deposit ticket is a display-only recovery note, but the relay stores it and returns it to
// every user of the channel, so each field is reduced to its one legal shape before it is saved:
// a decimal base-unit amount, a 20-byte address, a 32-byte transaction hash, a slot index. Returns
// the params object, or null when a field has another shape (the caller answers 400).
const MAX_SLOT_INDEX = 0xffffffff;
function depositTicketParams(body) {
  const { amount, depositor, txHash, recipientSlot, tokenIndex } = body || {};
  const amountText = typeof amount === 'string' ? amount
    : (Number.isSafeInteger(amount) && amount >= 0) || typeof amount === 'bigint' ? String(amount) : '';
  if (!/^[0-9]{1,78}$/.test(amountText)) return null;
  if (typeof depositor !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(depositor)) return null;
  if (typeof txHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(txHash)) return null;
  let slot = 0;
  if (recipientSlot !== undefined && recipientSlot !== null) {
    if (!Number.isInteger(recipientSlot) || recipientSlot < 0 || recipientSlot > MAX_SLOT_INDEX) return null;
    slot = recipientSlot;
  }
  const params = { amount: amountText, depositor, recipientSlot: slot, txHash };
  if (Number.isInteger(tokenIndex) && tokenIndex >= 0 && tokenIndex <= 0xffffffff) params.tokenIndex = tokenIndex;
  return params;
}
module.exports = {readTicketsFile, writeTicketsFile, depositTicketParams};
