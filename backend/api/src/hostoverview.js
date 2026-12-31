'use strict';
// Host Overview: turns what is stored about one host into data-type rows and collection issues. Pure functions, no I/O.
// Rules:  show only what the agent reported or the platform recorded  ·  "enabled" is not "working"  ·  a missing value stays missing
//         ·  when something could not be checked, never conclude that there are no problems.

const STALE_MIN = 15;                       // the same "recent" window as the host status on the Hosts page
const WINDOW_DAYS = 7;

const epochMs = (t) => { if (!t) return null; const v = Date.parse(String(t).replace(' ', 'T') + (/(Z|[+-]\d\d:?\d\d)$/i.test(String(t)) ? '' : 'Z')); return Number.isFinite(v) && v > 86400000 ? v : null; };   // 1970 = "never"
const time = (t) => (epochMs(t) === null ? null : t);
const ageMin = (t, now) => { const v = epochMs(t); return v === null ? null : Math.max(0, Math.round((now - v) / 60000)); };
const count = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);

// ---- resource usage the agent reported. state: 'column_missing' (migration 023 not applied) | 'not_sent' | 'disabled' | 'reported'
const METRICS = { cpu: ['percent', 'window_s', 'cores', 'load1', 'load5', 'load15'], memory: ['total_bytes', 'used_bytes'], disk: ['total_bytes', 'used_bytes', 'free_bytes'], network: ['rx_bytes', 'tx_bytes', 'rx_bytes_per_s', 'tx_bytes_per_s', 'window_s'] };
const METRIC_TEXT = { disk: ['path'], network: ['rx_unavailable'] };
function shapeMetrics(row) {
  if (!Object.prototype.hasOwnProperty.call(row, 'metrics')) return { state: 'column_missing' };
  let m = null; try { m = JSON.parse(row.metrics || 'null'); } catch { m = null; }
  if (!m || typeof m !== 'object' || Array.isArray(m)) return { state: 'not_sent' };
  if (m.disabled === true) return { state: 'disabled' };
  const out = { state: 'reported', errors: {} };
  for (const [section, numbers] of Object.entries(METRICS)) {
    const src = m[section]; out[section] = null;
    if (src && typeof src === 'object') {
      const got = {};
      for (const k of numbers) if (Number.isFinite(src[k]) && src[k] >= 0) got[k] = src[k];
      for (const k of METRIC_TEXT[section] || []) if (typeof src[k] === 'string' && src[k]) got[k] = src[k];
      if (section === 'network' && Array.isArray(src.interfaces)) got.interfaces = src.interfaces.filter((x) => typeof x === 'string');
      if (Object.keys(got).length) out[section] = got;
    }
    if (m.errors && typeof m.errors[section] === 'string') out.errors[section] = m.errors[section];
  }
  return out;
}

// -> what the agent said about itself, or null when nothing is stored. A field it did not send is null.
function shapeAgentReport(row) {
  if (!row) return null;
  let stats = {};
  try { const v = JSON.parse(row.stats || '{}'); if (v && typeof v === 'object' && !Array.isArray(v)) stats = v; } catch { stats = {}; }
  const num = (k) => (Number.isInteger(stats[k]) ? stats[k] : null);
  return {
    agent_id: row.agent_id || null, version: row.agent_version || null, runtime: row.agent_runtime || null, type: row.agent_type || null, collector: row.collector || null,
    os_family: row.os_family || null, os_arch: row.os_arch || null,
    uptime_s: Number(row.has_uptime) ? Number(row.uptime_s) : null,
    collectors: Number(row.has_collectors) ? (row.collectors || []) : null,
    tls_enabled: Number(row.has_tls) ? Boolean(Number(row.tls_enabled)) : null,
    stats: { sent_events: num('sent_events'), dropped_events: num('dropped_events'), rejected_events: num('rejected_events'), send_failures: num('send_failures'), spool_batches: num('spool_batches'), last_error: typeof stats.last_error === 'string' ? stats.last_error : null },
    reported_ts: time(row.reported_ts),
    metrics: shapeMetrics(row),
  };
}

// The data types this platform knows, which agent collectors produce them, and where their records are.
const TYPES = [
  { id: 'logs', label: 'Logs', collectors: ['logs', 'journald', 'macos_log', 'macos_system', 'windows_events'], tab: 'events' },
  { id: 'fim', label: 'File integrity (changes and baseline)', collectors: ['fim'], tab: 'files' },
  { id: 'software', label: 'Installed software', collectors: ['inventory'], tab: 'software', snapshot: true },
  { id: 'processes', label: 'Running processes', collectors: ['inventory'], tab: 'processes', snapshot: true },
  { id: 'connections', label: 'Network connections and listening ports', collectors: ['inventory'], tab: 'network', snapshot: true },
];
// kinds of record that come from other collectors: listed only when this host has them. Their collectors are not named in the agent heartbeat.
const OTHER = { 'container.runtime': 'Container activity', 'container.config': 'Container configuration', 'container.image': 'Container images', 'k8s.inventory': 'Kubernetes objects', 'k8s.rbac': 'Kubernetes access rules', 'k8s.audit': 'Kubernetes audit records' };
const COVERED = new Set(['log', 'fim', 'inventory.software', 'inventory.process', 'heartbeat']);

// records: { logs|fim|software|processes|connections: { n, newest, note? } | undefined (= could not be read) }, families: [{ k, n, newest }] or null
function dataTypes(report, records, families) {
  const enabled = report && report.collectors;
  const rows = TYPES.map((t) => {
    const r = records[t.id];
    const on = enabled ? t.collectors.filter((c) => enabled.includes(c)) : [];
    const agent = !enabled ? 'unknown' : on.length ? 'enabled' : 'not_enabled';
    const have = r ? count(r.n) : null;
    const status = !r ? 'unavailable' : have > 0 || time(r.newest) ? 'received' : agent === 'enabled' ? 'enabled_no_records' : agent === 'not_enabled' ? 'not_enabled' : 'no_records';
    return { id: t.id, label: t.label, tab: t.tab, snapshot: Boolean(t.snapshot), agent, agent_collectors: on, status, records: have, newest: r ? time(r.newest) : null, note: (r && r.note) || '' };
  });
  for (const f of families || []) {
    if (COVERED.has(f.k)) continue;
    rows.push({ id: f.k, label: Object.prototype.hasOwnProperty.call(OTHER, f.k) ? OTHER[f.k] : `Other records (${String(f.k).slice(0, 40)})`, tab: 'events', snapshot: false, agent: 'not_in_heartbeat', agent_collectors: [], status: 'received', records: count(f.n), newest: time(f.newest), note: '' });
  }
  return rows;
}

// ---- issues
const METRIC_NAME = { cpu: 'CPU', memory: 'memory', disk: 'disk', network: 'network' };
const SOURCE_SEVERITY = { error: 'error', permission_denied: 'error', stale: 'warning', lagging: 'warning', limited: 'warning', not_found: 'warning', unsupported: 'info', unreported: 'info', disabled: 'info' };
const SOURCE_TITLE = { error: 'reported an error', permission_denied: 'cannot be read: permission denied', stale: 'has not been reported on recently', lagging: 'is arriving late', limited: 'is collected only in part', not_found: 'was not found on the host',
  unsupported: 'cannot be collected on this host', unreported: 'does not report its health', disabled: 'is turned off' };
const ORDER = { error: 0, warning: 1, info: 2 };

/**
 * in: { report, reportState: 'ok'|'none'|'not_installed'|'error', lastHeartbeat, sources (System Logs coverage) | null, statusText, rejected: { n, reasons } | null, types, failed: [section names], now }
 * -> { items: [{ severity, title, explanation, detail, from: 'agent'|'platform', at }], complete }   complete=false: some check could not be made
 */
function issues(x) {
  const now = x.now || Date.now(); const out = []; let complete = true;
  const add = (severity, title, explanation, extra = {}) => out.push({ severity, title, explanation, detail: extra.detail || '', from: extra.from || 'platform', at: time(extra.at) });

  const hb = ageMin(x.lastHeartbeat, now);
  if (hb === null) add('warning', 'No heartbeat has been recorded', 'The platform has no check-in from an agent on this host, so it cannot tell whether an agent is running.');
  else if (hb > STALE_MIN) add('error', 'The agent has not checked in recently', `The last heartbeat is older than ${STALE_MIN} minutes. The agent may be stopped, offline or unable to send. Everything below describes the past.`, { at: x.lastHeartbeat });

  if (x.reportState === 'not_installed') { complete = false; add('info', 'Agent self-report is not available', 'The table that keeps heartbeat details is not installed or not readable (migration 022), so enabled collectors, uptime and send errors cannot be shown or checked.'); }
  else if (x.reportState === 'error') { complete = false; add('warning', 'Agent self-report could not be read', 'The database did not answer for the heartbeat details, so enabled collectors and send errors were not checked.'); }
  else if (x.reportState === 'none') { complete = false; add('info', 'No heartbeat details stored yet', 'Nothing about the agent\'s collectors or send errors has been stored for this host. They appear after the next heartbeat once the updated processor is running.'); }

  const r = x.report;
  if (r) {
    const s = r.stats; const at = r.reported_ts; const since = 'This counter runs from when the agent last started, so the problem may be over.';
    if (s.dropped_events > 0) add('error', `The agent discarded ${s.dropped_events} event(s)`, `Its local send queue was full, so these were never delivered. ${since}`, { from: 'agent', at });
    if (s.rejected_events > 0) add('warning', `The server refused ${s.rejected_events} event(s) from this agent`, `They failed the server's format or identity checks. ${since}`, { from: 'agent', at });
    // These counts arrive INSIDE a heartbeat. That heartbeat reached the platform, so the agent delivered successfully after every failure it counts: they are history.
    // The exception: after HTTP 400 / 413 / 422 the agent sets the batch aside and never sends it again, so that data is missing here.
    const refusedBatch = /^HTTP (400|413|422)\b/.test(s.last_error || '');
    if (refusedBatch) add('warning', `The server refused a whole batch from this agent (${s.last_error})`, 'The agent set that batch aside and does not send it again, so those events are missing here.', { from: 'agent', at });
    if (s.send_failures > 0) add('info', `${s.send_failures} send attempt(s) failed earlier; delivery has worked since`, 'The heartbeat that reported this reached the platform, so the agent sent successfully after these failures. It keeps unsent data and retries. The count runs from when the agent last started.', { from: 'agent', at, detail: s.last_error && !refusedBatch ? `Most recent error: ${s.last_error}` : '' });
    else if (s.last_error && !refusedBatch) add('info', 'An earlier send error; delivery has worked since', 'The heartbeat that reported this reached the platform afterwards. The agent does not clear its last error after a success.', { from: 'agent', at, detail: s.last_error });
    const m = r.metrics;
    if (m && m.state === 'reported') for (const [k, why] of Object.entries(m.errors)) add('warning', `The agent could not read ${METRIC_NAME[k]} usage`, 'No figure is shown for it. The reason the agent gave is below.', { from: 'agent', at, detail: why });
    const age = ageMin(at, now);
    if (age !== null && age > STALE_MIN && !(hb !== null && hb > STALE_MIN)) { complete = false; add('warning', 'Heartbeat details are out of date', `The stored self-report is older than ${STALE_MIN} minutes although the agent has checked in since.`, { at }); }
  }

  if (x.sources === null) { complete = false; add('warning', 'System log collection health could not be read', 'Permission problems and collector errors for system logs were not checked.'); }
  for (const s of x.sources || []) {
    if (Object.prototype.hasOwnProperty.call(SOURCE_SEVERITY, s.status)) add(SOURCE_SEVERITY[s.status], `Log source "${s.channel || s.id}" ${SOURCE_TITLE[s.status]}`, (x.statusText || {})[s.status] || '', { from: s.reported ? 'agent' : 'platform', detail: s.detail, at: s.last_poll });
    if (s.parse_failures > 0) add('warning', `Log source "${s.channel || s.id}" has ${s.parse_failures} record(s) that could not be parsed`, 'Counted by the agent since it started.', { from: 'agent', at: s.last_poll });
  }

  if (x.rejected === null) { complete = false; add('warning', 'Rejected records could not be checked', 'The list of records the platform refused could not be read.'); }
  else if (x.rejected.n > 0) add('warning', `${x.rejected.n} record(s) from this agent were rejected in the last 24 hours`, 'The platform could not accept or store them. The reasons are recorded by the platform.', { detail: x.rejected.reasons.map((q) => `${q.n} × ${q.reason}`).join('\n'), at: x.rejected.newest });

  for (const t of x.types || []) {
    if (t.status === 'enabled_no_records') add('info', `${t.label}: enabled, but nothing stored in the last ${WINDOW_DAYS} days`, 'The agent lists the collector as turned on. A quiet source and a failing collector look the same here: the heartbeat does not report success or failure for it.');
    if (t.status === 'unavailable') { complete = false; add('warning', `${t.label}: stored records could not be read`, 'This data type was not checked.'); }
  }
  for (const name of x.failed || []) { complete = false; add('warning', `${name} could not be loaded`, 'The database did not answer for this part of the page. Reload to try again.'); }

  out.sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);
  return { items: out, complete };
}

module.exports = { shapeMetrics, shapeAgentReport, dataTypes, issues, epochMs, ageMin, STALE_MIN, WINDOW_DAYS, TYPES };
