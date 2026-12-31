'use strict';
// Prometheus metrics for the API (docs/metrics.md). Text exposition format 0.0.4, no dependencies.
//  * GET /metrics is OFF unless METRICS_TOKEN (16+ characters) is set, then it needs `Authorization: Bearer <token>`. It is mounted on the API port only, outside /api, so the web console's reverse
//    proxy (which forwards /api only) never exposes it.
//  * Request metrics use the matched route TEMPLATE ("/incidents/:id"), never the raw path, and the number of distinct series is capped, so ids and scanners cannot blow up the label set.
//  * Database gauges are read at most once every CACHE_MS and every group is guarded: one failing query drops only its own metrics and bumps kavach_metrics_collect_errors_total.
//  * Nothing here contains user names, hosts, addresses or any record content: counts and timings only.
const crypto = require('crypto');
const { monitorEventLoopDelay } = require('perf_hooks');

const BUCKETS = [0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10];
const MAX_SERIES = 400;
const CACHE_MS = 15000;
const started = Date.now() / 1000;
const reqs = new Map();       // "METHOD|route|status" -> count
const hist = new Map();       // "METHOD|route" -> { b: [..counts per bucket..], sum, count }
const errors = new Map();     // group -> count
let loop = null; try { loop = monitorEventLoopDelay({ resolution: 20 }); loop.enable(); } catch { /* optional */ }

const esc = (v) => String(v).replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/"/g, '\\"');
const labels = (o) => { const k = Object.keys(o); return k.length ? '{' + k.map((x) => `${x}="${esc(o[x])}"`).join(',') + '}' : ''; };

function record(method, route, status, seconds) {
  const rk = `${method}|${route}`;
  if (!hist.has(rk) && hist.size >= MAX_SERIES) { route = '(other)'; }
  const key = `${method}|${route}|${status}`;
  if (!reqs.has(key) && reqs.size >= MAX_SERIES * 2) return;
  reqs.set(key, (reqs.get(key) || 0) + 1);
  const hk = `${method}|${route}`;
  let hv = hist.get(hk); if (!hv) { hv = { b: BUCKETS.map(() => 0), sum: 0, count: 0 }; hist.set(hk, hv); }
  BUCKETS.forEach((le, i) => { if (seconds <= le) hv.b[i]++; });
  hv.sum += seconds; hv.count++;
}
function middleware(req, res, next) {
  const t0 = process.hrtime.bigint();
  res.on('finish', () => {
    const route = req.route && req.route.path ? (req.baseUrl || '') + req.route.path : '(unmatched)';
    record(req.method, route, res.statusCode, Number(process.hrtime.bigint() - t0) / 1e9);
  });
  next();
}

/** 'Bearer <token>' compared in constant time; false when metrics are disabled. */
function authorised(header, token = process.env.METRICS_TOKEN || '') {
  if (token.length < 16) return false;
  const m = /^Bearer (.+)$/.exec(String(header || '')); if (!m) return false;
  const a = crypto.createHash('sha256').update(m[1]).digest(); const b = crypto.createHash('sha256').update(token).digest();
  return crypto.timingSafeEqual(a, b);
}
const enabled = (token = process.env.METRICS_TOKEN || '') => token.length >= 16;

let cache = { at: 0, lines: [] };
const STATUS = "(SELECT incident_id, argMax(new_status, ts) AS a_status FROM siem.incident_actions WHERE new_status != '' GROUP BY incident_id)";
/** Database-backed gauges as exposition lines. `ch` is the ClickHouse helper (query, ping). */
async function dbLines(ch) {
  const out = []; const g = (name, help, type = 'gauge') => out.push(`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`);
  const guarded = async (group, fn) => { try { await fn(); } catch { errors.set(group, (errors.get(group) || 0) + 1); } };
  const t0 = Date.now(); let up = 0;
  try { up = (await ch.ping()) ? 1 : 0; } catch { up = 0; }
  g('kavach_clickhouse_up', '1 when the API can reach ClickHouse'); out.push(`kavach_clickhouse_up ${up}`);
  g('kavach_clickhouse_ping_seconds', 'Round trip of the ClickHouse ping'); out.push(`kavach_clickhouse_ping_seconds ${((Date.now() - t0) / 1000).toFixed(4)}`);
  if (!up) return out;
  await guarded('ingest_lag', async () => {
    const r = (await ch.query("SELECT dateDiff('second', max(ingest_ts), now64(3)) AS lag FROM siem.events"))[0];
    g('kavach_ingest_lag_seconds', 'Seconds since the newest stored event was ingested'); out.push(`kavach_ingest_lag_seconds ${Number(r.lag) || 0}`);
  });
  await guarded('incidents', async () => {
    const rows = await ch.query(`SELECT i.severity AS sev, count() AS n FROM siem.incidents AS i FINAL LEFT JOIN ${STATUS} AS s ON s.incident_id = i.incident_id WHERE i.merged_into = '' AND i.last_ts > now() - INTERVAL 7 DAY AND if(s.a_status = '', 'new', s.a_status) IN ('new', 'investigating', 'escalated') GROUP BY sev`);
    g('kavach_incidents_open', 'Open incidents active in the last 7 days, by severity');
    const by = Object.fromEntries(rows.map((r) => [r.sev, Number(r.n)]));
    for (const s of ['low', 'medium', 'high', 'critical']) out.push(`kavach_incidents_open${labels({ severity: s })} ${by[s] || 0}`);
  });
  await guarded('response_actions', async () => {
    const rows = await ch.query('SELECT status, count() AS n FROM siem.response_actions FINAL GROUP BY status');
    g('kavach_response_actions', 'Response action requests by status'); for (const r of rows) out.push(`kavach_response_actions${labels({ status: r.status })} ${Number(r.n)}`);
  });
  await guarded('slack_outbox', async () => {
    let rows; try { rows = await ch.query('SELECT status, count() AS n FROM siem.slack_outbox FINAL GROUP BY status'); } catch (e) { if (/UNKNOWN_TABLE|doesn't exist|does not exist/i.test(String(e.message))) { g('kavach_slack_outbox_available', '1 when the Slack outbox table exists'); out.push('kavach_slack_outbox_available 0'); return; } throw e; }
    g('kavach_slack_outbox_available', '1 when the Slack outbox table exists'); out.push('kavach_slack_outbox_available 1');
    const by = Object.fromEntries(rows.map((r) => [r.status, Number(r.n)]));
    g('kavach_slack_outbox', 'Slack delivery records by status (dead = gave up and needs an operator)');
    for (const s of ['pending', 'sending', 'sent', 'dead', 'failed', 'cancelled']) out.push(`kavach_slack_outbox${labels({ status: s })} ${by[s] || 0}`);
  });
  await guarded('audit_spool', async () => {
    const a = require('./audit').stats();
    g('kavach_audit_spool_ok', '1 when audit entries are written to disk before being sent (0: memory only; see kavach_audit_spool_errors_total)'); out.push(`kavach_audit_spool_ok ${a.enabled && a.spool_ok ? 1 : 0}`);
    g('kavach_audit_queued', 'Audit entries accepted but not yet confirmed by ClickHouse'); out.push(`kavach_audit_queued ${a.queued}`);
    g('kavach_audit_dropped_total', 'Audit entries dropped because the queue passed AUDIT_SPOOL_MAX while ClickHouse was unreachable (should stay 0)'); out.push(`kavach_audit_dropped_total ${a.dropped}`);
    g('kavach_audit_flush_failures_total', 'Failed attempts to send audit entries to ClickHouse'); out.push(`kavach_audit_flush_failures_total ${a.flush_failures}`);
    g('kavach_audit_spool_errors_total', 'Failures writing the audit spool'); out.push(`kavach_audit_spool_errors_total ${a.spool_errors}`);
  });
  await guarded('jira_outbox', async () => {
    let rows; try { rows = await ch.query('SELECT status, count() AS n FROM siem.jira_outbox FINAL GROUP BY status'); } catch (e) { if (/UNKNOWN_TABLE|doesn't exist|does not exist/i.test(String(e.message))) return; throw e; }
    const by = Object.fromEntries(rows.map((r) => [r.status, Number(r.n)]));
    g('kavach_jira_outbox', 'Jira operations by status (dead and unsupported need an operator; skipped were left unsent on purpose)');
    for (const s of ['pending', 'sending', 'sent', 'dead', 'unsupported', 'skipped', 'cancelled']) out.push(`kavach_jira_outbox${labels({ status: s })} ${by[s] || 0}`);
  });
  await guarded('suppressions', async () => {
    let r; try { r = (await ch.query("SELECT count() AS n FROM siem.rule_suppressions FINAL WHERE status = 'active' AND expires_ts > now64(3)"))[0]; } catch (e) { if (/UNKNOWN_TABLE|doesn't exist|does not exist/i.test(String(e.message))) return; throw e; }
    g('kavach_rule_suppressions_active', 'Active rule suppressions'); out.push(`kavach_rule_suppressions_active ${Number(r.n)}`);
  });
  return out;
}

function processLines() {
  const out = []; const g = (n, h2, t = 'gauge') => out.push(`# HELP ${n} ${h2}`, `# TYPE ${n} ${t}`);
  g('kavach_api_start_time_seconds', 'Unix time the API process started'); out.push(`kavach_api_start_time_seconds ${started.toFixed(0)}`);
  g('process_resident_memory_bytes', 'Resident memory of the API process'); out.push(`process_resident_memory_bytes ${process.memoryUsage().rss}`);
  const c = process.cpuUsage(); g('process_cpu_seconds_total', 'CPU time of the API process', 'counter'); out.push(`process_cpu_seconds_total ${((c.user + c.system) / 1e6).toFixed(3)}`);
  if (loop) { g('nodejs_eventloop_delay_p99_seconds', 'p99 event-loop delay'); out.push(`nodejs_eventloop_delay_p99_seconds ${(loop.percentile(99) / 1e9).toFixed(6)}`); }
  return out;
}
function httpLines() {
  const out = [];
  out.push('# HELP kavach_api_http_requests_total HTTP requests by method, route template and status', '# TYPE kavach_api_http_requests_total counter');
  for (const [k, n] of [...reqs.entries()].sort()) { const [method, route, status] = k.split('|'); out.push(`kavach_api_http_requests_total${labels({ method, route, status })} ${n}`); }
  out.push('# HELP kavach_api_http_request_duration_seconds HTTP request duration by method and route template', '# TYPE kavach_api_http_request_duration_seconds histogram');
  for (const [k, v] of [...hist.entries()].sort()) {
    const [method, route] = k.split('|');
    BUCKETS.forEach((le, i) => out.push(`kavach_api_http_request_duration_seconds_bucket${labels({ method, route, le })} ${v.b[i]}`));
    out.push(`kavach_api_http_request_duration_seconds_bucket${labels({ method, route, le: '+Inf' })} ${v.count}`, `kavach_api_http_request_duration_seconds_sum${labels({ method, route })} ${v.sum.toFixed(6)}`, `kavach_api_http_request_duration_seconds_count${labels({ method, route })} ${v.count}`);
  }
  out.push('# HELP kavach_metrics_collect_errors_total Failed collections of a database metric group', '# TYPE kavach_metrics_collect_errors_total counter');
  for (const [grp, n] of [...errors.entries()].sort()) out.push(`kavach_metrics_collect_errors_total${labels({ group: grp })} ${n}`);
  return out;
}

async function render(ch, now = Date.now()) {
  if (now - cache.at > CACHE_MS) cache = { at: now, lines: await dbLines(ch) };
  return [...processLines(), ...cache.lines, ...httpLines()].join('\n') + '\n';
}
/** Express handler: 404 when disabled (indistinguishable from no such route), 401 without the right token. */
const handler = (ch) => async (req, res) => {
  if (!enabled()) return res.status(404).json({ error: 'not found' });
  if (!authorised(req.headers.authorization)) { res.setHeader('WWW-Authenticate', 'Bearer'); return res.status(401).json({ error: 'unauthorised' }); }
  try { res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8'); res.send(await render(ch)); } catch (e) { res.status(500).type('text/plain').send('# metrics unavailable\n'); }
};
const _reset = () => { reqs.clear(); hist.clear(); errors.clear(); cache = { at: 0, lines: [] }; };
module.exports = { middleware, handler, render, record, authorised, enabled, labels, esc, _reset, BUCKETS, MAX_SERIES };
