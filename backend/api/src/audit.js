'use strict';
// Audit log writer. Every entry is first written to a local spool file (write-ahead: appended and fsynced BEFORE log() returns), then sent to siem.audit_log in batches.
//  * A crash, a kill -9, a restart or a ClickHouse outage no longer loses entries: the spool is replayed at the next start and an entry leaves the spool only after ClickHouse accepted it.
//  * Delivery is AT LEAST ONCE: if the process dies after ClickHouse accepted a batch but before the spool was compacted, that batch is sent again at the next start (a duplicate row, never a missing one).
//  * One process per spool directory. Replicas need their own directory (a volume, or a Kubernetes emptyDir per pod).
//  * If the spool cannot be written (read-only disk, full disk) the API keeps working and falls back to the old in-memory queue; the failure is counted (audit.stats()) and shown on /metrics.
// Settings: AUDIT_SPOOL_DIR (default /var/lib/siem-audit; empty or "off" disables the spool), AUDIT_SPOOL_MAX (entries kept while ClickHouse is unreachable, default 100000; the OLDEST are dropped
// beyond it and counted), AUDIT_SPOOL_FSYNC (default true: fsync every entry; false trades power-loss safety for speed).
const ch = require('./ch');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const BATCH = 5000;
let cfg = {};
let q = [];
let fd = null;
let file = null;
let inflight = null;
let droppedAtCompact = 0;
const stats = { enabled: false, spool_ok: false, queued: 0, flushed: 0, flush_failures: 0, dropped: 0, recovered: 0, corrupt_lines: 0, spool_errors: 0, last_error: '' };

function readConfig(env = process.env) {
  const raw = env.AUDIT_SPOOL_DIR === undefined ? '/var/lib/siem-audit' : String(env.AUDIT_SPOOL_DIR).trim();
  const max = parseInt(env.AUDIT_SPOOL_MAX || '100000', 10);
  return { dir: ['', 'off', 'false', '0'].includes(raw.toLowerCase()) ? '' : raw, max: Number.isFinite(max) ? Math.min(Math.max(max, 1000), 5000000) : 100000, fsync: String(env.AUDIT_SPOOL_FSYNC || 'true').toLowerCase() !== 'false' };
}

function spoolFail(e) { stats.spool_errors++; stats.spool_ok = false; stats.last_error = 'spool: ' + String(e && e.message).slice(0, 120); console.error('audit spool failed (entries are kept in memory only until it recovers):', e && e.message); }

function closeFd() { try { if (fd !== null) fs.closeSync(fd); } catch { /* already closed */ } fd = null; }

function openSpool() {
  closeFd();
  if (!cfg.dir) { stats.enabled = false; stats.spool_ok = false; return; }
  stats.enabled = true;
  try {
    fs.mkdirSync(cfg.dir, { recursive: true, mode: 0o700 });
    file = path.join(cfg.dir, 'pending.jsonl');
    fd = fs.openSync(file, 'a', 0o600);
    stats.spool_ok = true;
  } catch (e) { spoolFail(e); }
}

/** Entries a previous run wrote but ClickHouse never confirmed. A torn last line (the process died mid-write) is skipped and counted. */
function recover() {
  if (!cfg.dir || !file) return;
  let text = '';
  try { text = fs.readFileSync(file, 'utf8'); } catch (e) { if (e.code !== 'ENOENT') spoolFail(e); return; }
  const rows = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try { const r = JSON.parse(line); if (r && typeof r === 'object' && r.ts && r.action) rows.push(r); else stats.corrupt_lines++; } catch { stats.corrupt_lines++; }
  }
  if (rows.length) { q = rows.concat(q); stats.recovered += rows.length; console.error(`audit: recovered ${rows.length} unsent entr${rows.length === 1 ? 'y' : 'ies'} from ${file}`); }
}

function persist(row) {
  if (fd === null) return;
  try { fs.writeSync(fd, JSON.stringify(row) + '\n'); if (cfg.fsync) fs.fsyncSync(fd); } catch (e) { spoolFail(e); }
}

/** After ClickHouse accepted entries: rewrite the spool to hold only what is still unsent (an empty queue truncates it). */
function compact() {
  if (!cfg.dir || !file) return;
  try {
    if (!q.length && fd !== null) { fs.ftruncateSync(fd, 0); if (cfg.fsync) fs.fsyncSync(fd); stats.spool_ok = true; return; }
    const tmp = file + '.tmp';
    const t = fs.openSync(tmp, 'w', 0o600);
    try { fs.writeSync(t, q.map((r) => JSON.stringify(r)).join('\n') + (q.length ? '\n' : '')); if (cfg.fsync) fs.fsyncSync(t); } finally { fs.closeSync(t); }
    fs.renameSync(tmp, file);
    openSpool();                                           // the old descriptor points at the replaced file
  } catch (e) { spoolFail(e); }
}

function init(env = process.env) {
  cfg = readConfig(env);
  q = [];
  droppedAtCompact = 0;
  Object.assign(stats, { enabled: false, spool_ok: false, queued: 0, flushed: 0, flush_failures: 0, dropped: 0, recovered: 0, corrupt_lines: 0, spool_errors: 0, last_error: '' });
  openSpool();
  recover();
  stats.queued = q.length;
}

function log(req, action, resource, detail = '', outcome = 'ok') {
  const row = {
    ts: ch.ts(new Date()), request_id: req.id || crypto.randomUUID(), user: req.user ? req.user.name : (req.body && typeof req.body.username === 'string' && req.body.username.slice(0, 64)) || '-',      // always a string: one odd value must not poison the whole insert batch
    role: req.user ? req.user.role : '', action, resource: String(resource).slice(0, 300), detail: String(detail).slice(0, 500),
    ip: req.ip || '', outcome,
  };
  persist(row);                                             // write-ahead: on disk before this call returns
  q.push(row);
  if (q.length > cfg.max) {
    const n = q.length - cfg.max; q = q.slice(n); stats.dropped += n; stats.last_error = `queue over AUDIT_SPOOL_MAX: ${stats.dropped} oldest entr${stats.dropped === 1 ? 'y' : 'ies'} dropped`;
    if (stats.dropped - droppedAtCompact >= Math.ceil(cfg.max / 10)) { droppedAtCompact = stats.dropped; compact(); }      // keeps the file within about 110% of the cap (a rewrite on every entry would be too slow)
  }
  stats.queued = q.length;
}

async function drain() {
  while (q.length) {
    const batch = q.slice(0, BATCH);
    try { await ch.insert('audit_log', batch); } catch (e) { stats.flush_failures++; stats.last_error = 'flush: ' + String(e.message).slice(0, 120); console.error('audit flush failed:', e.message); return; }
    const sent = new Set(batch);
    q = q.filter((r) => !sent.has(r));
    stats.flushed += batch.length;
    compact();
  }
  stats.queued = 0;
}

function flush() {
  if (!inflight) inflight = drain().finally(() => { inflight = null; stats.queued = q.length; });
  return inflight;                                          // overlapping callers (the timer and a shutdown) share one pass, so a batch is never sent twice at the same moment
}

init();
setInterval(flush, 2000).unref();
module.exports = { log, flush, stats: () => ({ ...stats, queued: q.length }), _init: init, _close: closeFd };
