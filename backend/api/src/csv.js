'use strict';
// CSV for exports (docs/exports.md). RFC 4180 quoting with CRLF line ends, a UTF-8 byte-order mark so spreadsheets read non-ASCII text correctly, and protection against CSV / formula injection:
// a text cell that starts with = + - @ tab or CR is prefixed with an apostrophe, so a spreadsheet shows it as text instead of running it (log text, user names and rule names are attacker-influenced).
const BOM = '﻿';
const DANGEROUS = /^[=+\-@\t\r]/;

function cell(v) {
  if (v === null || v === undefined) return '';
  let s;
  if (typeof v === 'number') s = Number.isFinite(v) ? String(v) : '';
  else if (typeof v === 'boolean') s = v ? 'true' : 'false';
  else if (Array.isArray(v)) s = v.map((x) => (x && typeof x === 'object' ? JSON.stringify(x) : String(x))).join('; ');
  else if (typeof v === 'object') s = JSON.stringify(v);
  else s = String(v);
  s = s.replace(/\u0000/g, '');
  if (typeof v !== 'number' && DANGEROUS.test(s)) s = "'" + s;
  return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}
/** columns: [key] or [{key, label, get}]; rows: objects. Returns the whole file as text. */
function toCsv(columns, rows) {
  const cols = columns.map((c) => (typeof c === 'string' ? { key: c, label: c } : { label: c.key, ...c }));
  const lines = [cols.map((c) => cell(c.label)).join(',')];
  for (const r of rows) lines.push(cols.map((c) => cell(c.get ? c.get(r) : r[c.key])).join(','));
  return BOM + lines.join('\r\n') + '\r\n';
}
/** A file name that cannot carry a path or header injection: letters, digits, dash. */
const fileName = (name, now = new Date()) => `kavach-${String(name).replace(/[^A-Za-z0-9-]/g, '-').slice(0, 40)}-${now.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z')}.csv`;
module.exports = { toCsv, cell, fileName, BOM };
