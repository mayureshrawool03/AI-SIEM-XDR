'use strict';
// System Logs API (docs/system-logs.md): operating-system log records (Windows System / Security, Linux journald + syslog + auth, macOS unified log) as collected by the agent,
// with per-host / per-source collection health. Read-only. Every filter is validated and BOUND as a ClickHouse parameter; there is no way to send SQL through it.
// The honesty rule: an empty result is never reported as "healthy". Collection state (disabled, not found, permission denied, stale, lagging, never reported) travels with every answer.
const fmt = require('../eventfmt');
const ch = require('../ch');
const audit = require('../audit');
const auth = require('../auth');
const { timeRange, RANGES } = require('../filters');
const catalog = require('../syslog_catalog.json');

const num = (k, d, lo, hi) => { const v = parseInt(process.env[k] || '', 10); return Number.isFinite(v) ? Math.min(Math.max(v, lo), hi) : d; };
const POLL_STALE_MIN = num('SYSLOG_POLL_STALE_MIN', 15, 2, 1440);        // a source whose agent has not reported on it for this long is "stale" (health is written every ~2 min)
const LAG_WARN_S = num('SYSLOG_LAG_WARN_S', 300, 10, 86400);              // event-time to stored-time 95th percentile above this is "lagging"
const LAG_WINDOW_MIN = num('SYSLOG_LAG_WINDOW_MIN', 60, 10, 1440);       // only records stored this recently decide "lagging": a backlog delivered hours ago is not a delay now
const HEARTBEAT_STALE_MIN = num('SYSLOG_HEARTBEAT_STALE_MIN', 15, 2, 1440);
const MAX_OFFSET = 10000, MAX_LIMIT = 200, COUNT_CAP = 10000;
const RETENTION_DAYS = num('SYSLOG_RETENTION_DAYS', 30, 7, 3650);

const OS = ['linux', 'windows', 'macos'];
const SOURCES = ['journald', 'syslog', 'auth', 'windows_system', 'windows_security', 'macos_security', 'macos_system'];
const LEVELS = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'];       // index = the syslog numeric severity stored in system_logs.level (255 = the source did not say)
const SEVERITY_NAME = (n) => (n >= 0 && n <= 7 ? LEVELS[n] : 'unknown');
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
class BadRequest extends Error { constructor(msg, code, hint) { super(msg); this.code = code; this.hint = hint; } }

// every status a source can show, worst first (the host shows its worst)
const STATUS_ORDER = ['error', 'permission_denied', 'stale', 'not_found', 'lagging', 'limited', 'unreported', 'unsupported', 'not_applicable', 'disabled', 'collecting', 'healthy'];
const STATUS_TEXT = {
  healthy: 'The agent reports this source as configured and polled recently.',
  collecting: 'Configured and polled, but no event has been read from it yet. A quiet source and a broken one look the same until something arrives.',
  lagging: 'Events stored recently arrived long after they happened.',
  limited: 'Collected with reduced visibility (see the detail).',
  stale: 'The agent has not reported on this source recently. It may be stopped or offline: nothing here describes the present.',
  not_found: 'The agent looked for this source and it does not exist on the host.',
  permission_denied: 'The agent is not allowed to read this source. Nothing is being collected from it.',
  error: 'The collector reported an error (see the detail). Nothing can be assumed about this source.',
  disabled: 'Turned off in the agent configuration.',
  not_applicable: 'This file does not exist on the host, but another source of the same kind (for example the other distribution\'s file name) is being collected, so this is expected.',
  unsupported: 'The collector cannot read this source on this host.',
  no_report: 'This host is known, but its agent has reported no system-log collection health and no system log has been stored for it. Nothing can be concluded about it.',
  unreported: 'Records from this source exist, but the host\'s agent does not report collection health (an older agent). Its state cannot be confirmed.',
};

const epochMs = (t) => { if (!t) return null; const v = Date.parse(String(t).replace(' ', 'T') + (/[zZ]|[+-]\d\d:?\d\d$/.test(String(t)) ? '' : 'Z')); return Number.isFinite(v) && v > 86400000 ? v : null; };   // ClickHouse epoch (1970) = "never"
const ageMin = (t, now) => { const v = epochMs(t); return v == null ? null : Math.max(0, Math.round((now - v) / 60000)); };

// One source on one host -> its status. Pure and exported for tests. h = the health row (or null), l = what system_logs holds for it in the last 24 h (or null).
function sourceStatus(h, l, now = Date.now(), hostHeartbeatMin = null) {
  if (!h) return l && Number(l.n) > 0 ? 'unreported' : null;
  const state = String(h.state || 'error');
  if (state !== 'ok' && state !== 'limited') return has(STATUS_TEXT, state) ? state : 'error';
  const poll = ageMin(h.last_poll_ts, now);
  if (poll == null || poll > POLL_STALE_MIN) return 'stale';
  if (hostHeartbeatMin != null && hostHeartbeatMin > HEARTBEAT_STALE_MIN) return 'stale';
  if (l && Number(l.recent_n) > 0 && Number(l.recent_lag_p95_s) > LAG_WARN_S) return 'lagging';
  if (state === 'limited') return 'limited';
  return (Number(h.events) || 0) === 0 && !(l && Number(l.n) > 0) ? 'collecting' : 'healthy';
}
// lag_p95_s: records stored in the last LAG_WINDOW_MIN (null when none were); lag_p95_24h_s: the whole day, for information
const lags = (l) => ({ lag_p95_s: l && Number(l.recent_n) > 0 ? Math.round(Number(l.recent_lag_p95_s)) : null, lag_p95_24h_s: l ? Math.round(Number(l.lag_p95_s)) : null, lag_window_min: LAG_WINDOW_MIN });
const worst = (list) => STATUS_ORDER.find((s) => list.includes(s)) || 'unreported';

function scopeText(f) {
  const bits = [f.from && f.to ? `${f.from} to ${f.to} (UTC)` : `last ${f.range || '24h'}`];
  if (f.asset) bits.push(`host ${f.asset}`);
  if (f.os) bits.push(`OS ${f.os}`);
  if (f.source) bits.push(`source ${f.source}`);
  if (f.level) bits.push(`level ${f.level}`);
  if (f.event_id) bits.push(`event id ${f.event_id}`);
  if (f.user) bits.push(`user ${f.user}`);
  if (f.q) bits.push(`text contains "${f.q}"`);
  if (f.demo === 'hide') bits.push('demo data hidden'); else if (f.demo === 'only') bits.push('demo data only');
  return bits.join(', ');
}

// Every user-supplied filter in one place: validated, then turned into WHERE conditions with bound parameters. Unknown values are an ERROR, never silently ignored (a typo must not widen a search).
function build(req) {
  const q = req.query; const f = {};
  for (const k of ['from', 'to']) if (q[k] && Number.isNaN(Date.parse(q[k]))) throw new BadRequest(`'${k}' is not a valid date`, 'bad_time', 'Use a date and time such as 2026-11-22T10:00:00Z, or pick a range.');
  if (q.from && q.to && Date.parse(q.from) > Date.parse(q.to)) throw new BadRequest('The start of the time range is after its end', 'bad_time', 'Swap the two times.');
  if (!q.from && q.range && !has(RANGES, q.range)) throw new BadRequest(`Unknown time range '${String(q.range).slice(0, 20)}'`, 'bad_time', `Use one of: ${Object.keys(RANGES).join(', ')}.`);
  const t = timeRange(req);
  const conds = ['ts >= {t_from:DateTime64(3)} AND ts <= {t_to:DateTime64(3)}']; const params = { ...t.params };
  if (q.from && q.to) { f.from = String(q.from).slice(0, 40); f.to = String(q.to).slice(0, 40); } else f.range = q.range || '24h';
  if (q.asset) { f.asset = String(q.asset).slice(0, 200); params.f_asset = f.asset; conds.push('asset_id = {f_asset:String}'); }
  if (q.os) { if (!OS.includes(q.os)) throw new BadRequest(`Unknown operating system '${String(q.os).slice(0, 20)}'`, 'bad_os', `Use one of: ${OS.join(', ')}.`); f.os = q.os; params.f_os = q.os; conds.push('os = {f_os:String}'); }
  if (q.source) { if (!SOURCES.includes(q.source)) throw new BadRequest(`Unknown source '${String(q.source).slice(0, 30)}'`, 'bad_source', `Use one of: ${SOURCES.join(', ')}.`); f.source = q.source; params.f_source = q.source; conds.push('source = {f_source:String}'); }
  if (q.level) {
    const names = String(q.level).split(',').map((x) => x.trim()).filter(Boolean);
    const bad = names.find((n) => n !== 'unknown' && !LEVELS.includes(n));
    if (bad) throw new BadRequest(`Unknown level '${bad.slice(0, 20)}'`, 'bad_level', `Use any of: ${LEVELS.join(', ')}, unknown.`);
    const nums = names.map((n) => (n === 'unknown' ? 255 : LEVELS.indexOf(n)));
    if (nums.length) { f.level = names.join(','); conds.push(`level IN (${nums.join(',')})`); }          // integers built from a fixed list: never user text
  }
  if (q.event_id) { if (!/^[A-Za-z0-9._-]{1,32}$/.test(String(q.event_id))) throw new BadRequest('Event id may contain only letters, digits, dot, dash and underscore (max 32)', 'bad_event_id'); f.event_id = String(q.event_id); params.f_code = f.event_id; conds.push('event_code = {f_code:String}'); }
  if (q.user) { f.user = String(q.user).slice(0, 256); params.f_user = f.user; conds.push('user = {f_user:String}'); }
  if (q.q) { f.q = String(q.q).slice(0, 120); params.f_q = f.q; conds.push('positionCaseInsensitive(message, {f_q:String}) > 0'); }
  if (q.demo) { if (q.demo !== 'hide' && q.demo !== 'only') throw new BadRequest(`Unknown demo-data setting '${String(q.demo).slice(0, 20)}'`, 'bad_demo', "Use 'hide' or 'only'."); f.demo = q.demo; conds.push(q.demo === 'hide' ? 'synthetic = 0' : 'synthetic = 1'); }
  return { where: conds.join(' AND '), params, f, t };
}
const guard = (fn) => async (req, res) => {
  try { return await fn(req, res); } catch (e) { if (e instanceof BadRequest) return { __status: 400, error: e.message, code: e.code, hint: e.hint }; throw e; }
};

const readableSyslog = (r, message, opts) => fmt.formatEvent({ family: 'log', message, hostname: r.hostname, user: r.user, process: r.process, src_ip: r.src_ip }, opts);
module.exports = (app, h) => {
  const demoSql = (req) => (req.query.demo === 'hide' ? 'AND synthetic = 0' : req.query.demo === 'only' ? 'AND synthetic = 1' : '');

  // ---- coverage: per host and source, what the agent says and what is actually stored. Used by the page header AND to qualify every empty result.
  async function coverage(req) {
    const now = Date.now(); const p = { lag_min: LAG_WINDOW_MIN }; let hostCond = '1'; let hcond = '1';
    if (req.query.asset) { p.c_asset = String(req.query.asset).slice(0, 200); hostCond = 'asset_id = {c_asset:String}'; }
    if (req.query.os && OS.includes(req.query.os)) { p.c_os = req.query.os; hcond = 'os = {c_os:String}'; }
    const dm = demoSql(req);
    const [assets, health, logs, dlq] = await Promise.all([
      ch.query(`SELECT asset_id, anyLast(hostname) AS hostname, anyLast(os_name) AS os_name, max(last_heartbeat) AS last_heartbeat, max(last_seen) AS last_seen FROM siem.assets WHERE kind = 'host' AND ${hostCond} ${dm} GROUP BY asset_id ORDER BY last_seen DESC LIMIT 2000`, p),
      ch.query(`SELECT asset_id, source, argMax(os, reported_ts) AS host_os, argMax(category, reported_ts) AS category, argMax(channel, reported_ts) AS channel, argMax(state, reported_ts) AS state, argMax(detail, reported_ts) AS detail,
        argMax(events, reported_ts) AS events, argMax(parse_failures, reported_ts) AS parse_failures, argMax(last_event_ts, reported_ts) AS last_event_ts, argMax(last_poll_ts, reported_ts) AS last_poll_ts, max(reported_ts) AS last_report
        FROM siem.log_source_health WHERE ${hostCond} AND ${hcond} ${dm} GROUP BY asset_id, source LIMIT 20000`, p),
      ch.query(`SELECT asset_id, source, anyLast(os) AS host_os, count() AS n, max(ts) AS newest, quantile(0.95)(dateDiff('second', ts, ingest_ts)) AS lag_p95_s, countIf(ingest_ts >= now() - toIntervalMinute({lag_min:UInt32})) AS recent_n, quantileIf(0.95)(dateDiff('second', ts, ingest_ts), ingest_ts >= now() - toIntervalMinute({lag_min:UInt32})) AS recent_lag_p95_s, countIf(ts_source != 'original') AS ts_fallback
        FROM siem.system_logs WHERE ts >= now() - INTERVAL 24 HOUR AND ${hostCond} AND ${hcond} ${dm} GROUP BY asset_id, source LIMIT 20000`, p),
      ch.query(`SELECT agent_id, count() AS n FROM siem.dead_letters WHERE received_at >= now() - INTERVAL 24 HOUR GROUP BY agent_id LIMIT 5000`).catch(() => []),
    ]);
    const hostsBy = new Map(assets.map((a) => [a.asset_id, a]));
    const hh = new Map(); const ll = new Map();
    for (const r of health) { if (!hh.has(r.asset_id)) hh.set(r.asset_id, new Map()); hh.get(r.asset_id).set(r.source, r); }
    for (const r of logs) { if (!ll.has(r.asset_id)) ll.set(r.asset_id, []); ll.get(r.asset_id).push(r); }
    const rej = new Map(dlq.map((r) => [r.agent_id, Number(r.n)]));
    const ids = new Set([...hostsBy.keys(), ...hh.keys(), ...ll.keys()]);
    const hosts = [];
    for (const id of ids) {
      const a = hostsBy.get(id) || {}; const hb = ageMin(a.last_heartbeat, now);
      const hs = hh.get(id) || new Map(); const logRows = ll.get(id) || [];
      const sources = [];
      for (const [sid, hr] of hs) {
        const l = logRows.find((x) => x.source === hr.category) || null;
        const st = sourceStatus(hr, l, now, hb);
        sources.push({ id: sid, category: hr.category, channel: hr.channel, state: hr.state, status: st, detail: hr.detail, events_since_start: Number(hr.events), parse_failures: Number(hr.parse_failures),
          events_24h: l ? Number(l.n) : 0, last_event: epochMs(hr.last_event_ts) ? hr.last_event_ts : (l ? l.newest : null), last_event_age_min: ageMin(epochMs(hr.last_event_ts) ? hr.last_event_ts : (l && l.newest), now),
          last_poll: hr.last_poll_ts, last_poll_age_min: ageMin(hr.last_poll_ts, now), ...lags(l), ts_fallback_24h: l ? Number(l.ts_fallback) : 0, reported: true });
      }
      // a file that does not exist is normal when its sibling (auth.log vs secure, syslog vs messages) is being collected: not a fault
      for (const s of sources) if (s.status === 'not_found' && s.id.startsWith('file:') && sources.some((o) => o !== s && o.category === s.category && ['healthy', 'collecting', 'lagging', 'limited'].includes(o.status))) s.status = 'not_applicable';
      const seen = new Set([...hs.values()].map((x) => x.category));
      for (const l of logRows) if (!seen.has(l.source)) {                          // stored records from a source this agent does not report on
        sources.push({ id: l.source, category: l.source, channel: '', state: 'unreported', status: 'unreported', detail: '', events_since_start: null, parse_failures: null, events_24h: Number(l.n), last_event: l.newest, last_event_age_min: ageMin(l.newest, now),
          last_poll: null, last_poll_age_min: null, ...lags(l), ts_fallback_24h: Number(l.ts_fallback), reported: false });
      }
      const os = (hs.size ? [...hs.values()][0].host_os : (logRows[0] && logRows[0].host_os)) || '';
      // an expected-absent sibling file, or a source switched off on purpose, never decides the host's state while something else is being collected (each still shows on its own chip)
      const considered = sources.map((s) => s.status).filter((x) => x !== 'not_applicable' && x !== 'disabled');
      const status = considered.length ? worst(considered) : (sources.length ? (sources.some((s) => s.status === 'disabled') ? 'disabled' : 'not_applicable') : 'no_report');
      if (!sources.length && !a.asset_id) continue;
      hosts.push({ asset_id: id, hostname: a.hostname || id, os, os_name: a.os_name || '', status, last_heartbeat: a.last_heartbeat || null, heartbeat_age_min: hb, rejected_24h: rej.get(id) || 0,
        reports_health: hs.size > 0, sources: sources.sort((x, y) => STATUS_ORDER.indexOf(x.status) - STATUS_ORDER.indexOf(y.status) || x.id.localeCompare(y.id)) });
    }
    const rank = (s) => (s === 'no_report' ? STATUS_ORDER.indexOf('stale') : STATUS_ORDER.indexOf(s));      // a host that sends no health at all is as concerning as a stale one
    hosts.sort((a, b) => rank(a.status) - rank(b.status) || a.hostname.localeCompare(b.hostname));
    const summary = { hosts: hosts.length, by_status: {}, by_os: {}, sources_total: 0, sources_healthy: 0, parse_failures: 0, rejected_24h: [...rej.values()].reduce((x, y) => x + y, 0) };
    for (const x of hosts) {
      summary.by_status[x.status] = (summary.by_status[x.status] || 0) + 1; summary.by_os[x.os || 'unknown'] = (summary.by_os[x.os || 'unknown'] || 0) + 1;
      for (const s of x.sources) { summary.sources_total++; if (s.status === 'healthy') summary.sources_healthy++; summary.parse_failures += s.parse_failures || 0; }
    }
    return { generated: new Date(now).toISOString(), hosts, summary, thresholds: { poll_stale_min: POLL_STALE_MIN, lag_warn_s: LAG_WARN_S, lag_window_min: LAG_WINDOW_MIN, heartbeat_stale_min: HEARTBEAT_STALE_MIN }, status_text: STATUS_TEXT };
  }
  module.exports.coverage = coverage;                                 // the Host Overview shows the same per-source health, so the two pages cannot disagree

  app.get('/syslogs/meta', ...h('read', async () => ({
    platforms: catalog.platforms, not_collected: catalog.not_collected, unverifiable: catalog.unverifiable, os: OS, sources: SOURCES, levels: LEVELS, status_text: STATUS_TEXT, status_order: STATUS_ORDER,
    retention_days: RETENTION_DAYS, limits: { max_rows: MAX_LIMIT, max_offset: MAX_OFFSET, count_cap: COUNT_CAP, text_chars: 120 },
    thresholds: { poll_stale_min: POLL_STALE_MIN, lag_warn_s: LAG_WARN_S, heartbeat_stale_min: HEARTBEAT_STALE_MIN },
    notes: ['Search is a case-insensitive text match on the message. For field queries use Threat Hunting.', 'Times are stored in UTC and shown in the console\'s display time zone; the detail view shows UTC and the source clock offset.', 'Reading logs is not written to the audit log; viewing a raw record is.'],
  })));

  app.get('/syslogs/coverage', ...h('read', guard(async (req) => coverage(req))));

  app.get('/syslogs', ...h('read', guard(async (req) => {
    const { where, params, f, t } = build(req);
    const limit = Math.min(Math.max(parseInt(req.query.limit || '50', 10) || 50, 1), MAX_LIMIT);
    const offset = Math.max(parseInt(req.query.offset || '0', 10) || 0, 0);
    if (offset > MAX_OFFSET) throw new BadRequest(`Page too deep (offset ${offset})`, 'too_deep', `Only the first ${MAX_OFFSET} rows can be paged through. Narrow the time range or add a filter.`);
    const dir = String(req.query.order || '').toLowerCase() === 'asc' ? 'ASC' : 'DESC';
    const [rows, cnt, cov] = await Promise.all([
      ch.query(`SELECT event_id, ts, collected_ts, ingest_ts, ts_source, asset_id, hostname, os, source, channel, level, severity, event_code, user, process, src_ip, substringUTF8(message, 1, 400) AS message, substringUTF8(message, 1, 8000) AS _fm_message, truncated, rule_id, synthetic
        FROM siem.system_logs WHERE ${where} ORDER BY ts ${dir}, event_id LIMIT {lim:UInt32} OFFSET {off:UInt32}`, { ...params, lim: limit + 1, off: offset }),
      ch.query(`SELECT count() AS n FROM (SELECT 1 FROM siem.system_logs WHERE ${where} LIMIT ${COUNT_CAP + 1})`, params),
      coverage({ query: { asset: f.asset, os: f.os, demo: f.demo } }).catch((e) => ({ error: e.message })),
    ]);
    const more = rows.length > limit; const page = rows.slice(0, limit).map(({ _fm_message, ...r }) => ({ ...r, readable: readableSyslog(r, _fm_message === undefined ? r.message : _fm_message), level: Number(r.level), level_name: SEVERITY_NAME(Number(r.level)), severity: Number(r.severity), truncated: Number(r.truncated) === 1, synthetic: Number(r.synthetic) === 1 }));
    const total = Number(cnt[0] ? cnt[0].n : 0);
    const out = { range: { from: t.from, to: t.to }, scope: scopeText(f), filters: f, rows: page, total: Math.min(total, COUNT_CAP), total_capped: total > COUNT_CAP, limit, offset, next_offset: more ? offset + limit : null };
    if (cov.error) out.coverage_error = 'Collection health could not be read, so an empty result here cannot be interpreted.';
    else {
      const bad = cov.hosts.filter((x) => x.status !== 'healthy');
      out.coverage = { summary: cov.summary, hosts_not_healthy: bad.length, hosts: cov.hosts.length };
      // the sentence the page shows when there are no rows: why "nothing" does not mean "all clear"
      if (!page.length) out.empty_note = !cov.hosts.length ? 'No host has reported system-log collection or stored any system log. Nothing can be concluded about any host.'
        : bad.length ? `No records match, but ${bad.length} of ${cov.hosts.length} host(s) are not fully collecting (${[...new Set(bad.map((x) => x.status))].join(', ')}). The absence of records does not mean nothing happened there.`
        : 'No records match these filters. All hosts in scope report their sources as healthy, so this is a genuine absence in the data collected, not a collection fault.';
    }
    return out;
  })));

  // values for the filter drop-downs, within the current scope (not the filters that are being chosen)
  app.get('/syslogs/facets', ...h('read', guard(async (req) => {
    const { where, params } = build({ query: { ...req.query, os: undefined, source: undefined, level: undefined, event_id: undefined, user: undefined, q: undefined } });
    const top = (col, n = 30) => ch.query(`SELECT toString(${col}) AS k, count() AS n FROM siem.system_logs WHERE ${where} AND toString(${col}) != '' GROUP BY k ORDER BY n DESC LIMIT ${n}`, params);
    const [os, source, event_code, user, level] = await Promise.all([top('os'), top('source'), top('event_code', 50), top('user', 30), top('level')]);
    return { os, source, event_code, user, level: level.map((r) => ({ k: SEVERITY_NAME(Number(r.k)), n: Number(r.n) })) };
  })));

  // one record as a file: raw text only for those who may see it, and both facts are audited
  app.get('/syslogs/export', ...h('read', guard(async (req) => {
    const id = String(req.query.id || '').slice(0, 200);
    if (!/^[A-Za-z0-9._:-]{8,200}$/.test(id)) throw new BadRequest('No valid record id given', 'bad_id');
    const r = await ch.query('SELECT * FROM siem.system_logs WHERE event_id = {id:String} LIMIT 1', { id });
    if (!r[0]) return { __status: 404, error: 'Record not found: it may have expired (retention) or the link is wrong', code: 'not_found' };
    const doc = { ...r[0] }; const canRaw = auth.can(req.user && req.user.role, 'raw_logs');
    if (!canRaw) { delete doc.raw; doc.raw_hidden = true; }
    audit.log(req, 'export.json', `syslogs:${id}`, canRaw ? '1 record, raw included' : '1 record, raw withheld');
    return { __file: { name: `kavach-syslog-${id.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 80)}.json`, body: JSON.stringify(doc, null, 2) } };
  })));

  app.get('/syslogs/doc', ...h('read', guard(async (req) => {
    const id = String(req.query.id || '').slice(0, 200);
    if (!/^[A-Za-z0-9._:-]{8,200}$/.test(id)) throw new BadRequest('No valid record id given', 'bad_id');
    const r = await ch.query('SELECT * FROM siem.system_logs WHERE event_id = {id:String} LIMIT 1', { id });
    if (!r[0]) return { __status: 404, error: 'Record not found: it may have expired (retention) or the link is wrong', code: 'not_found' };
    const row = r[0]; const canRaw = auth.can(req.user && req.user.role, 'raw_logs');
    const doc = { ...row, level: Number(row.level), level_name: SEVERITY_NAME(Number(row.level)), severity: Number(row.severity), truncated: Number(row.truncated) === 1, synthetic: Number(row.synthetic) === 1 };
    delete doc.raw;
    if (canRaw) { doc.raw = row.raw; audit.log(req, 'syslogs.raw.view', id, `${row.hostname} ${row.source}`); } else doc.raw_hidden = true;
    // pivots: the host, the alerts this record produced or sits next to, and the incidents those belong to
    const t = epochMs(row.ts); const near = { a: row.asset_id, id, t0: new Date(t - 600000).toISOString().replace('T', ' ').replace('Z', ''), t1: new Date(t + 600000).toISOString().replace('T', ' ').replace('Z', '') };
    const [linked, nearby] = await Promise.all([
      ch.query('SELECT alert_id, ts, level, rule_id, description, source FROM siem.alerts WHERE asset_id = {a:String} AND has(event_ids, {id:String}) ORDER BY ts DESC LIMIT 20', near),
      ch.query('SELECT alert_id, ts, level, rule_id, description, source FROM siem.alerts WHERE asset_id = {a:String} AND ts >= {t0:DateTime64(3)} AND ts <= {t1:DateTime64(3)} AND NOT has(event_ids, {id:String}) ORDER BY level DESC, ts DESC LIMIT 20', near),
    ]);
    let incidents = null; let incidents_note = '';
    const ids = [...linked, ...nearby].map((x) => x.alert_id);
    if (ids.length) {
      try {
        incidents = await ch.query(`SELECT incident_id, argMax(title, updated_ts) AS title, argMax(severity, updated_ts) AS severity FROM siem.incidents WHERE incident_id IN (SELECT incident_id FROM siem.incident_members WHERE alert_id IN {ids:Array(String)})
          GROUP BY incident_id HAVING argMax(merged_into, updated_ts) = '' ORDER BY max(updated_ts) DESC LIMIT 10`, { ids });
      } catch (e) { incidents_note = 'Incidents could not be looked up (the incident tables may not be installed).'; }
    } else incidents = [];
    return { doc, readable: readableSyslog(row, row.message, { max: 8000, oneLine: false }), host: { asset_id: row.asset_id, hostname: row.hostname }, related: { linked_alerts: linked, nearby_alerts: nearby, incidents, incidents_note, nearby_window_min: 10 },
      note: 'Related alerts are observations to review, not proof that this record is malicious.' };
  })));
};
module.exports._pure = { sourceStatus, lags, worst, scopeText, STATUS_ORDER, STATUS_TEXT, LEVELS, SOURCES, OS, SEVERITY_NAME, ageMin };
module.exports._catalog = catalog;
