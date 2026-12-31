'use strict';
// SOC overview for L1 analysts (docs/soc-overview.md). READ-ONLY: every endpoint is a GET with `read` permission (the audit list needs `admin`), every filter is validated and
// bound as a parameter, every query is bounded (time window, LIMIT, row caps) and nothing here writes to the database or acts on a system.
// The panels are built from what the platform really collects (soc_catalog.json lists, per source, how it is collected and what is missing). A source nothing collects is reported as
// "unsupported", a source that collects but produced nothing is "no_signal", and a source whose newest event is old is "stale": none of them is ever shown as "all clear".
// All endpoints share ONE scope (time range, asset, severity band, demo toggle) so counts, charts and tables agree.
const fs = require('fs'); const path = require('path');
const ch = require('../ch');
const { timeRange, where, bandExpr, BANDS } = require('../filters');

const CATALOG = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'soc_catalog.json'), 'utf8'));
const num = (name, def, min, max) => { const v = parseInt(process.env[name] || '', 10); return Number.isFinite(v) ? Math.min(max, Math.max(min, v)) : def; };
const CFG = () => ({
  failMin: num('SOC_FAIL_MIN', 5, 2, 1000),                 // failed logons before a later success is flagged
  failWindowMin: num('SOC_FAIL_WINDOW_MIN', 10, 1, 240),    // the success must follow the failures within this many minutes
  proxWindowMin: num('SOC_PROX_WINDOW_MIN', 15, 1, 240),    // endpoint and network alerts on one host within this many minutes
  staleMin: num('SOC_STALE_MIN', 30, 5, 1440),              // newest event older than this: ingestion looks stopped
  maxRows: num('SOC_MAX_ROWS', 10, 3, 50),                  // rows per ranked list
  retentionDays: num('RETENTION_DAYS', 0, 0, 3650),         // 0 = unknown to the API (set it to what the migrations were applied with)
});

const SEVERITIES = Object.keys(BANDS);
const J = (v, d) => { try { return v ? JSON.parse(v) : d; } catch { return d; } };
const q = (v, n = 200) => (typeof v === 'string' ? v.slice(0, n) : '');
const dq = (s) => '"' + String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';          // a value inside a Threat Hunting (DQL) query

// ---- alert classes. These are fixed server-side predicates over alert fields, never user input.
const CLASS = {
  privilege: { title: 'Privilege and account changes', sql: "hasAny(groups, ['account_changed','adduser','sudo','su','service_installed','scheduled_task'])",
    why: 'Accounts created, enabled or added to privileged groups, services and scheduled tasks installed. Common attacker steps, and also normal administration.', source: 'privilege_changes', hunt: 'groups:account_changed' },
  process: { title: 'Suspicious process execution', sql: "(hasAny(groups, ['suspicious_process','powershell']) OR startsWith(rule_id, 'sx-proc-'))",
    why: 'A process with an offensive-tool name or running from a world-writable folder, or a PowerShell script block with known abuse patterns. Check who started it and why.', source: 'process', hunt: 'groups:suspicious_process' },
  malware: { title: 'Malware / EDR findings', sql: "hasAny(groups, ['malware','virus','rootcheck'])",
    why: 'Windows Defender detections and rootkit/virus checks. Look at what was detected and whether the product already acted.', source: 'malware_edr', hunt: 'groups:malware' },
  integrity: { title: 'File integrity changes', sql: "(startsWith(rule_id, 'sx-fim-') OR has(groups, 'syscheck'))",
    why: 'A monitored file was created, changed or deleted. Check whether a package update or an admin explains it.', source: 'fim', hunt: 'rule_id:sx-fim-100' },
  policy: { title: 'Policy and defence changes', sql: "hasAny(groups, ['policy_changed','log_cleared','defense_impairment','config_changed'])",
    why: 'Audit policy changed, logs cleared, antivirus disabled or its exclusions changed. These weaken the evidence or the defences.', source: 'privilege_changes', hunt: 'groups:defense_impairment' },
};
const NETWORK_SQL = "(source = 'ioc' OR has(groups, 'ioc'))";
const WEB_SQL = "hasAny(groups, ['attack','web_scan','sql_injection','modsecurity'])";
const CONTAINER_SQL = "startsWith(rule_id, 'sx-ctr-')";
const K8S_SQL = "startsWith(rule_id, 'sx-k8s-')";
const AUTH_FAIL = "has(rule_groups, 'authentication_failed')";
// Windows 4624 is stored with the windows payload but is only grouped as a success for remote logons from public addresses, so successes are counted from the event id as well
const AUTH_OK = "(has(rule_groups, 'authentication_success') OR (position(data, '\"windows\"') > 0 AND JSONExtractUInt(data, 'windows', 'event_id') = 4624))";

// ================================================================== pure helpers (tested without a database)
function scopeText(s) {
  return `${s.from} to ${s.to} UTC · ${s.asset ? 'asset ' + s.asset : 'all assets'} · ${s.severity.length ? 'severity ' + s.severity.join(', ') : 'all severities'}${s.demo === 'hide' ? ' · demo data hidden' : s.demo === 'only' ? ' · demo data only' : ''}`;
}
function scopeOf(req) {
  const t = timeRange(req); const sev = q(req.query.severity).split(',').filter((b) => Object.prototype.hasOwnProperty.call(BANDS, b));
  return { from: t.from, to: t.to, bucket: t.bucket, range: req.query.range || (req.query.from ? 'custom' : '24h'), asset: q(req.query.asset), severity: sev, demo: ['hide', 'only'].includes(req.query.demo) ? req.query.demo : 'show' };
}
// the data state of one source: 'unsupported' (nothing collects it) | 'stale' (collected but ingestion looks stopped) | 'no_signal' (collected, nothing in 7 days) | 'available'
function sourceState(src, count7d, stale) {
  if (!src.supported) return 'unsupported';
  if (stale) return 'stale';
  return Number(count7d) > 0 ? 'available' : 'no_signal';
}
// the state of a PANEL from its sources: it is only "available" when every supported source is; unsupported parts make it "partial" (and are named)
function panelState(states) {
  const v = Object.values(states);
  if (!v.length) return 'available';
  if (v.every((s) => s === 'unsupported')) return 'unsupported';
  if (v.some((s) => s === 'stale')) return 'stale';
  const sup = v.filter((s) => s !== 'unsupported');
  if (sup.every((s) => s === 'no_signal')) return 'no_signal';
  if (v.some((s) => s === 'unsupported') || sup.some((s) => s === 'no_signal')) return 'partial';
  return 'available';
}
const STATE_NOTE = {
  available: '',
  partial: 'Some of the data this panel needs is not collected or produced nothing in the last 7 days: what is shown is incomplete. See the missing sources below.',
  no_signal: 'This source is collected but produced no matching events in the last 7 days. That says nothing about whether the activity is happening.',
  stale: 'Ingestion looks stopped (the newest event is old). Nothing below describes what is happening now.',
  unsupported: 'Nothing in this deployment collects this data. An empty panel here would be misleading, so no numbers are shown.',
};
// Repeated failures followed by a success, from per-(host, account) event lists [[epoch_ms, event_id, src_ip, kind(1 fail, 2 ok)]]: pure so it is tested exactly.
function failThenSuccess(groups, failMin, windowMin) {
  const w = windowMin * 60000; const out = [];
  for (const g of groups) {
    const ev = (g.events || []).slice().sort((a, b) => a[0] - b[0]);
    const succ = ev.filter((e) => e[3] === 2);
    for (const s of succ) {
      const fails = ev.filter((e) => e[3] === 1 && e[0] < s[0] && e[0] >= s[0] - w);
      if (fails.length >= failMin) {
        out.push({ asset_id: g.asset_id, hostname: g.hostname, user: g.user, failures: fails.length, first_failure_ms: fails[0][0], success_ms: s[0], success_event_id: s[1],
          success_src_ip: s[2], failure_src_ips: [...new Set(fails.map((f) => f[2]).filter(Boolean))].slice(0, 5), same_source: fails.some((f) => f[2] && f[2] === s[2]),
          event_ids: fails.slice(-10).map((f) => f[1]).concat([s[1]]) });
        break;                                    // one finding per account per host: the first success after the burst
      }
    }
  }
  return out.sort((a, b) => b.success_ms - a.success_ms);
}
// Endpoint and network alerts on the same host within the window: groups [{asset_id, hostname, alerts: [[ms, alert_id, class, description]]}]
function proximity(groups, windowMin) {
  const w = windowMin * 60000; const out = [];
  for (const g of groups) {
    const ep = (g.alerts || []).filter((a) => a[2] === 'endpoint'), nw = (g.alerts || []).filter((a) => a[2] === 'network');
    let best = null;
    for (const e of ep) for (const n of nw) { const d = Math.abs(e[0] - n[0]); if (d <= w && (!best || d < best.gap_ms)) best = { endpoint: e, network: n, gap_ms: d }; }
    if (best) out.push({ asset_id: g.asset_id, hostname: g.hostname, gap_s: Math.round(best.gap_ms / 1000), endpoint: { ts_ms: best.endpoint[0], alert_id: best.endpoint[1], description: best.endpoint[3] }, network: { ts_ms: best.network[0], alert_id: best.network[1], description: best.network[3] } });
  }
  return out.sort((a, b) => a.gap_s - b.gap_s);
}
const iso = (ms) => new Date(Number(ms)).toISOString();

let probeCache = null;
const PROBE_TTL_MS = 2 * 60 * 1000;

module.exports = (app, h) => {
  const evSpec = { ts: 'ts', asset: 'asset_id', sev: 'severity', synthetic: 'synthetic' };
  const alSpec = { ts: 'ts', asset: 'asset_id', sev: 'level', synthetic: 'synthetic' };
  const envelope = (req, extra) => { const s = scopeOf(req); return { scope: s, scope_text: scopeText(s), ...extra }; };
  const hunt = (s, index, query) => ({ index, q: query, asset: s.asset || '', from: iso(Date.parse(s.from.replace(' ', 'T') + 'Z')), to: iso(Date.parse(s.to.replace(' ', 'T') + 'Z')) });

  // What each source produced in the last 7 days, and how fresh ingestion is. Fixed queries, cached briefly. Used for every panel's data state.
  async function probe() {
    if (probeCache && Date.now() - probeCache.at < PROBE_TTL_MS) return probeCache.v;
    const safe = async (sql) => { try { return (await ch.query(sql))[0] || {}; } catch (e) { return { __error: String(e.message || e).slice(0, 200) }; } };
    const [ev, al, fim, conn] = await Promise.all([
      safe(`SELECT count() AS total, max(ts) AS newest, max(ingest_ts) AS newest_ingest,
        countIf(${AUTH_FAIL}) AS auth_failed, countIf(${AUTH_OK}) AS auth_ok, countIf(${AUTH_FAIL} AND user != '') AS auth_failed_user, countIf(family = 'heartbeat') AS heartbeat,
        countIf(family = 'container.runtime') AS container, countIf(family = 'k8s.audit') AS k8s, countIf(family = 'log' AND position(data, '"windows"') > 0) AS windows, countIf(has(rule_groups, 'macos')) AS macos,
        countIf(family = 'log' AND (has(rule_groups, 'sshd') OR has(rule_groups, 'pam') OR ${AUTH_FAIL} OR ${AUTH_OK})) AS linux_auth
        FROM siem.events WHERE ts > now() - INTERVAL 7 DAY`),
      safe(`SELECT count() AS total, countIf(${CLASS.privilege.sql}) AS privilege, countIf(${CLASS.process.sql}) AS process, countIf(${CLASS.malware.sql}) AS malware, countIf(${CLASS.integrity.sql}) AS integrity,
        countIf(${CLASS.policy.sql}) AS policy, countIf(${NETWORK_SQL}) AS network, countIf(${WEB_SQL}) AS web, countIf(${CONTAINER_SQL} OR ${K8S_SQL}) AS container FROM siem.alerts WHERE ts > now() - INTERVAL 7 DAY`),
      safe('SELECT count() AS n FROM siem.fim_events WHERE ts > now() - INTERVAL 7 DAY AND is_baseline = 0'),
      safe('SELECT count() AS n FROM siem.connections WHERE ts > now() - INTERVAL 7 DAY'),
    ]);
    const c = CFG(); const newestMs = ev.newest ? Date.parse(String(ev.newest).replace(' ', 'T') + 'Z') : null;
    const lagMin = newestMs ? Math.max(0, Math.round((Date.now() - newestMs) / 60000)) : null;
    const stale = !ev.__error && (newestMs === null || lagMin > c.staleMin);
    const n = {
      linux_auth: Number(ev.linux_auth || 0), windows_security: Number(ev.windows || 0), macos_log: Number(ev.macos || 0), privilege_changes: Number(al.privilege || 0) + Number(al.policy || 0), process: Number(al.process || 0),
      fim: Number(fim.n || 0), malware_edr: Number(al.malware || 0), network_connections: Number(conn.n || 0), web_app: Number(al.web || 0), container_k8s: Number(ev.container || 0) + Number(ev.k8s || 0) + Number(al.container || 0),
      heartbeat: Number(ev.heartbeat || 0),
    };
    const states = {}; for (const s of CATALOG.sources) states[s.id] = sourceState(s, n[s.id] || 0, stale);
    const v = { counts: n, states, newest: ev.newest || null, lag_min: lagMin, stale, stale_after_min: c.staleMin, total_events_7d: Number(ev.total || 0), auth_failed_7d: Number(ev.auth_failed || 0), auth_ok_7d: Number(ev.auth_ok || 0),
      auth_failed_with_user_pct: Number(ev.auth_failed) ? Math.round((100 * Number(ev.auth_failed_user)) / Number(ev.auth_failed)) : null, errors: [ev, al, fim, conn].filter((x) => x.__error).map((x) => x.__error) };
    probeCache = { at: Date.now(), v }; return v;
  }
  const panelMeta = (id, pr) => {
    const p = CATALOG.panels.find((x) => x.id === id); const ids = (p.sources || []).filter((s) => CATALOG.sources.some((c) => c.id === s)); const st = Object.fromEntries(ids.map((s) => [s, pr.states[s]]));
    const state = panelState(st); const missing = ids.filter((s) => st[s] === 'unsupported' || st[s] === 'no_signal').map((s) => { const c = CATALOG.sources.find((x) => x.id === s); return { id: s, title: c.title, state: st[s], enable: c.enable, limits: c.limits }; });
    return { panel: id, data_state: pr.errors.length ? (state === 'available' ? 'partial' : state) : state, state_note: STATE_NOTE[state], sources: st, missing, probe_errors: pr.errors, newest_event: pr.newest, lag_min: pr.lag_min };
  };

  // ---- coverage: the catalog plus what each source actually produced in the last 7 days
  app.get('/soc/coverage', ...h('read', async () => {
    const pr = await probe();
    return { generated_at: new Date().toISOString(), note: CATALOG.note, window: 'last 7 days (not affected by the page filters)', ingestion: { newest_event: pr.newest, lag_min: pr.lag_min, stale: pr.stale, stale_after_min: pr.stale_after_min },
      sources: CATALOG.sources.map((s) => ({ ...s, data_state: pr.states[s.id], events_7d: s.supported ? pr.counts[s.id] : null })), panels: CATALOG.panels.map((p) => ({ ...p, ...panelMeta(p.id, pr) })), unverifiable: CATALOG.unverifiable };
  }));

  // ---- alerts needing attention: by severity band and triage status
  app.get('/soc/attention', ...h('read', async (req) => {
    const w = where(req, alSpec); const c = CFG(); const pr = await probe();
    const [grid, top] = await Promise.all([
      ch.query(`SELECT band, status, count() AS n FROM (SELECT ${bandExpr('a.level')} AS band, coalesce(nullIf(s.status, ''), 'new') AS status FROM siem.alerts AS a LEFT JOIN
        (SELECT alert_id, argMax(status, updated_ts) AS status FROM siem.alert_status GROUP BY alert_id) AS s ON a.alert_id = s.alert_id WHERE ${w.sql.replace(/\b(ts|asset_id|level|synthetic)\b/g, 'a.$1')}) GROUP BY band, status`, w.params),
      ch.query(`SELECT a.alert_id AS alert_id, a.ts AS ts, a.level AS level, a.description AS description, a.hostname AS hostname, a.user AS user, a.src_ip AS src_ip, a.source AS source
        FROM siem.alerts AS a LEFT JOIN (SELECT alert_id, argMax(status, updated_ts) AS status FROM siem.alert_status GROUP BY alert_id) AS s ON a.alert_id = s.alert_id
        WHERE ${w.sql.replace(/\b(ts|asset_id|level|synthetic)\b/g, 'a.$1')} AND coalesce(nullIf(s.status, ''), 'new') = 'new' AND a.level >= 7 ORDER BY a.level DESC, a.ts DESC LIMIT {lim:UInt32}`, { ...w.params, lim: c.maxRows }),
    ]);
    const by = {}; for (const r of grid) { (by[r.band] ||= {})[r.status] = Number(r.n); }
    return envelope(req, { ...panelMeta('so.attention', pr), grid: by, total: grid.reduce((a, r) => a + Number(r.n), 0), untriaged_top: top,
      measures: 'Alerts in the scope above by severity band and triage status. The list shows the highest-level alerts still "new" (level 7 and above).' });
  }));

  // ---- authentication: successes and failures over time, accounts and hosts with most failures, and the failure-then-success review signal
  app.get('/soc/auth', ...h('read', async (req) => {
    const w = where(req, evSpec); const c = CFG(); const pr = await probe(); const s = scopeOf(req);
    const base = `${w.sql} AND family = 'log'`;
    const [series, failedBy, failedHosts, burstRows] = await Promise.all([
      ch.query(`SELECT toUnixTimestamp(toStartOfInterval(ts, INTERVAL {b:UInt32} SECOND)) AS t, countIf(${AUTH_FAIL}) AS failed, countIf(${AUTH_OK}) AS success FROM siem.events WHERE ${base} AND (${AUTH_FAIL} OR ${AUTH_OK}) GROUP BY t ORDER BY t`, { ...w.params, b: s.bucket }),
      ch.query(`SELECT user AS k, count() AS n, uniqExact(asset_id) AS hosts, uniqExact(src_ip) AS sources FROM siem.events WHERE ${base} AND ${AUTH_FAIL} AND user != '' GROUP BY k ORDER BY n DESC LIMIT {lim:UInt32}`, { ...w.params, lim: c.maxRows }),
      ch.query(`SELECT asset_id AS k, any(hostname) AS label, count() AS n, uniqExact(user) AS accounts FROM siem.events WHERE ${base} AND ${AUTH_FAIL} GROUP BY k ORDER BY n DESC LIMIT {lim:UInt32}`, { ...w.params, lim: c.maxRows }),
      ch.query(`SELECT asset_id, any(hostname) AS hostname, user, groupArray(200)((toUnixTimestamp64Milli(ts), event_id, src_ip, if(${AUTH_FAIL}, 1, 2))) AS events
        FROM siem.events WHERE ${base} AND user != '' AND (${AUTH_FAIL} OR ${AUTH_OK}) GROUP BY asset_id, user HAVING countIf(${AUTH_FAIL}) >= {fm:UInt32} AND countIf(${AUTH_OK}) > 0 LIMIT 500`, { ...w.params, fm: c.failMin }),
    ]);
    const groups = burstRows.map((r) => ({ asset_id: r.asset_id, hostname: r.hostname, user: r.user, events: (r.events || []).map((e) => [Number(e[0]), e[1], e[2], Number(e[3])]) }));
    const found = failThenSuccess(groups, c.failMin, c.failWindowMin).slice(0, c.maxRows).map((f) => ({ ...f, first_failure: iso(f.first_failure_ms), success: iso(f.success_ms),
      hunt: hunt(s, 'events', `user:${dq(f.user)} and (rule_groups:authentication_failed or rule_groups:authentication_success)`), reason: `${f.failures} failed logon(s) for ${f.user} on ${f.hostname || f.asset_id} in the ${c.failWindowMin} minutes before a successful one${f.same_source ? ' from the same address' : ''}. It can be a user who mistyped a password; it can be password guessing that worked.` }));
    return envelope(req, { ...panelMeta('so.auth', pr), bucket: s.bucket, series: series.map((r) => ({ t: Number(r.t), failed: Number(r.failed), success: Number(r.success) })), failed_by_user: failedBy, failed_by_host: failedHosts,
      failed_then_success: found, threshold: { failures: c.failMin, window_min: c.failWindowMin, note: 'SOC_FAIL_MIN failures within SOC_FAIL_WINDOW_MIN minutes before a success, per account and host. Both are configurable.' },
      attribution: { failed_events_with_user_pct: pr.auth_failed_with_user_pct, note: 'Share of failed logons in the last 7 days that name an account. Failures without a user cannot be attributed.' },
      hunt_failed: hunt(s, 'events', 'rule_groups:authentication_failed'), hunt_success: hunt(s, 'events', 'rule_groups:authentication_success'),
      measures: 'Failed and successful logons per time bucket from Linux/macOS/Windows authentication events. Windows successes are counted from event 4624 (service and machine logons are not collected).' });
  }));

  // ---- top hosts and users
  app.get('/soc/entities', ...h('read', async (req) => {
    const w = where(req, alSpec); const c = CFG(); const pr = await probe(); const s = scopeOf(req);
    const [hosts, users] = await Promise.all([
      ch.query(`SELECT asset_id AS k, any(hostname) AS label, count() AS n, max(level) AS top_level, countIf(level >= 10) AS high FROM siem.alerts WHERE ${w.sql} AND asset_id != '' GROUP BY k ORDER BY high DESC, n DESC LIMIT {lim:UInt32}`, { ...w.params, lim: c.maxRows }),
      ch.query(`SELECT user AS k, count() AS n, max(level) AS top_level, countIf(level >= 10) AS high, uniqExact(asset_id) AS hosts FROM siem.alerts WHERE ${w.sql} AND user != '' GROUP BY k ORDER BY high DESC, n DESC LIMIT {lim:UInt32}`, { ...w.params, lim: c.maxRows }),
    ]);
    return envelope(req, { ...panelMeta('so.entities', pr), hosts: hosts.map((r) => ({ ...r, hunt: { index: 'alerts', q: `asset_id:${dq(r.k)}`, asset: r.k, from: iso(Date.parse(s.from.replace(' ', 'T') + 'Z')), to: iso(Date.parse(s.to.replace(' ', 'T') + 'Z')) } })),
      users: users.map((r) => ({ ...r, hunt: hunt(s, 'alerts', `user:${dq(r.k)}`) })), measures: 'Hosts and accounts with the most alerts in the scope, ranked by high-severity count first. Alerts without a user or host are not ranked.' });
  }));

  // ---- high-signal security events: the five classes with counts and examples
  app.get('/soc/signals', ...h('read', async (req) => {
    const w = where(req, alSpec); const c = CFG(); const pr = await probe(); const s = scopeOf(req);
    const sel = Object.entries(CLASS).map(([k, d]) => `countIf(${d.sql}) AS ${k}_n, uniqExactIf(asset_id, ${d.sql}) AS ${k}_hosts, maxIf(level, ${d.sql}) AS ${k}_top`).join(', ');
    const [tot, ex] = await Promise.all([
      ch.query(`SELECT ${sel} FROM siem.alerts WHERE ${w.sql}`, w.params),
      ch.query(`SELECT cls, alert_id, ts, level, description, hostname, user FROM (SELECT multiIf(${Object.entries(CLASS).map(([k, d]) => `${d.sql}, '${k}'`).join(', ')}, '') AS cls, alert_id, ts, level, description, hostname, user
        FROM siem.alerts WHERE ${w.sql}) WHERE cls != '' ORDER BY level DESC, ts DESC LIMIT 1 BY cls, description LIMIT {lim:UInt32}`, { ...w.params, lim: c.maxRows * 5 }),
    ]);
    const t = tot[0] || {};
    const classes = Object.entries(CLASS).map(([k, d]) => ({ id: k, title: d.title, why: d.why, count: Number(t[k + '_n'] || 0), hosts: Number(t[k + '_hosts'] || 0), top_level: Number(t[k + '_top'] || 0),
      data_state: pr.states[d.source], examples: ex.filter((r) => r.cls === k).slice(0, 3), hunt: hunt(s, 'alerts', d.hunt) }));
    return envelope(req, { ...panelMeta('so.signals', pr), classes, measures: 'Alerts in five groups. A count of 0 means no such alert in the scope; check the data state of each group before reading it as quiet.' });
  }));

  // ---- network: outbound to public addresses (host snapshots), IOC matches; blocked traffic and IDS are reported as unsupported
  app.get('/soc/network', ...h('read', async (req) => {
    const c = CFG(); const pr = await probe(); const s = scopeOf(req);
    const w = where(req, { ts: 'ts', asset: 'asset_id' });                  // connection snapshots have no severity or demo flag: those filters do not apply here (the note says so)
    const priv = "(startsWith(remote_ip, '10.') OR startsWith(remote_ip, '192.168.') OR match(remote_ip, '^172\\\\.(1[6-9]|2[0-9]|3[01])\\\\.') OR startsWith(remote_ip, '127.') OR startsWith(remote_ip, '169.254.') OR remote_ip IN ('', '::1', '::', '0.0.0.0') OR startsWith(lower(remote_ip), 'fe80') OR startsWith(lower(remote_ip), 'fc') OR startsWith(lower(remote_ip), 'fd'))";
    const [out, ioc] = await Promise.all([
      ch.query(`SELECT remote_ip AS k, any(remote_port) AS port, uniqExact(asset_id) AS hosts, any(process) AS process, count() AS snapshots, max(ts) AS last FROM siem.connections WHERE ${w.sql} AND state = 'ESTABLISHED' AND NOT ${priv} GROUP BY k ORDER BY hosts DESC, snapshots DESC LIMIT {lim:UInt32}`, { ...w.params, lim: c.maxRows }),
      ch.query(`SELECT ioc_type AS k, count() AS n, uniqExact(ioc_value) AS indicators FROM siem.ioc_matches WHERE ${where(req, { ts: 'ts', asset: 'asset_id', synthetic: 'synthetic' }).sql} GROUP BY k ORDER BY n DESC LIMIT {lim:UInt32}`, { ...where(req, { ts: 'ts', asset: 'asset_id', synthetic: 'synthetic' }).params, lim: c.maxRows }),
    ]);
    return envelope(req, { ...panelMeta('so.network', pr), outbound: out.map((r) => ({ ...r, hosts: Number(r.hosts), snapshots: Number(r.snapshots) })), ioc, unsupported: ['blocked traffic', 'IDS/IPS detections'],
      note: 'Outbound connections come from per-host snapshots (every few minutes, 7-day retention), not from a firewall or flow log. An outbound connection to a public address is normal for most servers; it is shown so an unfamiliar one can be checked, not because it is bad. The severity filter does not apply to connection snapshots.',
      hunt_ioc: hunt(s, 'alerts', 'source:ioc') });
  }));

  // ---- applications: web attack patterns and web authentication failures; databases are unsupported
  app.get('/soc/apps', ...h('read', async (req) => {
    const w = where(req, alSpec); const c = CFG(); const pr = await probe(); const s = scopeOf(req);
    const [byRule, srcs] = await Promise.all([
      ch.query(`SELECT rule_id AS k, any(description) AS label, count() AS n, max(level) AS top_level, uniqExact(src_ip) AS sources FROM siem.alerts WHERE ${w.sql} AND ${WEB_SQL} GROUP BY k ORDER BY n DESC LIMIT {lim:UInt32}`, { ...w.params, lim: c.maxRows }),
      ch.query(`SELECT src_ip AS k, count() AS n, uniqExact(rule_id) AS rules FROM siem.alerts WHERE ${w.sql} AND ${WEB_SQL} AND src_ip != '' GROUP BY k ORDER BY n DESC LIMIT {lim:UInt32}`, { ...w.params, lim: c.maxRows }),
    ]);
    return envelope(req, { ...panelMeta('so.apps', pr), web_rules: byRule, web_sources: srcs, unsupported: ['database activity'], hunt: hunt(s, 'alerts', 'groups:attack'),
      note: 'These are signatures matched in web request lines. They show that a request looked like an attack, not that it worked. Web logs appear only if the agent was told to read them.' });
  }));

  // ---- cloud and containers
  app.get('/soc/cloud', ...h('read', async (req) => {
    const w = where(req, alSpec); const c = CFG(); const pr = await probe(); const s = scopeOf(req);
    const [alerts, risks] = await Promise.all([
      ch.query(`SELECT if(${CONTAINER_SQL}, 'container', 'kubernetes') AS k, rule_id, any(description) AS label, count() AS n, max(level) AS top_level, uniqExact(asset_id) AS assets FROM siem.alerts WHERE ${w.sql} AND (${CONTAINER_SQL} OR ${K8S_SQL}) GROUP BY k, rule_id ORDER BY n DESC LIMIT {lim:UInt32}`, { ...w.params, lim: c.maxRows * 2 }),
      ch.query("SELECT scope AS k, severity, count() AS n FROM (SELECT scope, check_id, resource_kind, resource_name, namespace, argMax(severity, ts) AS severity FROM siem.config_risks GROUP BY scope, check_id, resource_kind, resource_name, namespace) GROUP BY k, severity"),
    ]);
    return envelope(req, { ...panelMeta('so.cloud', pr), runtime_alerts: alerts, config_risks: risks, unsupported: ['AWS, Azure and GCP control-plane events'], hunt: hunt(s, 'alerts', 'rule_id:sx-ctr-*'),
      note: 'Configuration risks are the current state (not time filtered); runtime alerts follow the scope above.' });
  }));

  // ---- detection trends: by severity band and by detection source over the same buckets
  app.get('/soc/trend', ...h('read', async (req) => {
    const w = where(req, alSpec); const pr = await probe(); const s = scopeOf(req);
    const [byBand, bySource] = await Promise.all([
      ch.query(`SELECT toUnixTimestamp(toStartOfInterval(ts, INTERVAL {b:UInt32} SECOND)) AS t, ${bandExpr('level')} AS k, count() AS n FROM siem.alerts WHERE ${w.sql} GROUP BY t, k ORDER BY t`, { ...w.params, b: s.bucket }),
      ch.query(`SELECT toUnixTimestamp(toStartOfInterval(ts, INTERVAL {b:UInt32} SECOND)) AS t, source AS k, count() AS n FROM siem.alerts WHERE ${w.sql} GROUP BY t, k ORDER BY t`, { ...w.params, b: s.bucket }),
    ]);
    const norm = (r) => ({ t: Number(r.t), k: r.k, n: Number(r.n) });
    return envelope(req, { ...panelMeta('so.trend', pr), bucket: s.bucket, by_band: byBand.map(norm), by_source: bySource.map(norm),
      source_labels: { 'wazuh-ruleset': 'Wazuh rules', native: 'Native rules', ioc: 'Threat intel', 'ai-detector': 'AI detector (unconfirmed)', ueba: 'UEBA (unconfirmed)', 'custom-rule': 'Custom rules' }, measures: 'Alerts per time bucket. Bucket size follows the range; a bucket with no alerts is a real zero only if ingestion was healthy (see data source health).' });
  }));

  // ---- data source health and retention
  app.get('/soc/health', ...h('read', async (req) => {
    const c = CFG(); const pr = await probe(); const s = scopeOf(req);
    const safe = async (sql, p) => { try { return await ch.query(sql, p); } catch (e) { return { error: String(e.message || e).slice(0, 200) }; } };
    const [fam, hosts, dl, feeds, bounds, ueba] = await Promise.all([
      safe(`SELECT family AS k, max(ts) AS newest, count() AS n_24h, dateDiff('minute', max(ts), now()) AS age_min FROM siem.events WHERE ts > now() - INTERVAL 1 DAY GROUP BY k ORDER BY n_24h DESC LIMIT 20`),
      safe(`SELECT multiIf(ls > now() - INTERVAL 15 MINUTE, 'reporting', ls > now() - INTERVAL 1 DAY, 'silent_15m_to_1d', 'silent_over_1d') AS k, count() AS n FROM (SELECT asset_id, max(last_heartbeat) AS ls FROM siem.assets WHERE asset_id != '' ${s.demo === 'hide' ? "AND synthetic = 0" : ''} GROUP BY asset_id) GROUP BY k`),
      safe(`SELECT reason AS k, count() AS n FROM siem.dead_letters WHERE received_at > now() - INTERVAL 1 DAY GROUP BY k ORDER BY n DESC LIMIT 5`),
      safe(`SELECT feed AS k, count() AS indicators, dateDiff('day', max(feed_ts), now()) AS age_days FROM siem.ioc_feed FINAL GROUP BY k`),
      safe(`SELECT min(ts) AS oldest, max(ts) AS newest, count() AS total FROM siem.events`),
      safe(`SELECT detection, argMax(status, ts) AS status, max(ts) AS last_run, dateDiff('minute', max(ts), now()) AS age_min FROM siem.ueba_runs WHERE kind = 'detect' GROUP BY detection`),
    ]);
    const list = (x) => (Array.isArray(x) ? x : []);
    const hostMap = Object.fromEntries(list(hosts).map((r) => [r.k, Number(r.n)]));
    const b = list(bounds)[0] || {};
    const oldestMs = b.oldest ? Date.parse(String(b.oldest).replace(' ', 'T') + 'Z') : null; const heldDays = oldestMs ? Math.round((Date.now() - oldestMs) / 86400000 * 10) / 10 : null;
    return envelope(req, { ...panelMeta('so.health', pr), generated_at: new Date().toISOString(),
      ingestion: { newest_event: pr.newest, lag_min: pr.lag_min, stale: pr.stale, stale_after_min: c.staleMin, note: pr.stale ? 'No recent events: ingestion may be stopped, or the whole estate is silent.' : 'Newest stored event is recent.' },
      sources: CATALOG.sources.map((x) => ({ id: x.id, title: x.title, supported: x.supported, data_state: pr.states[x.id], events_7d: x.supported ? pr.counts[x.id] : null })),
      families: list(fam).map((r) => ({ ...r, age_min: Number(r.age_min), n_24h: Number(r.n_24h) })), hosts: { reporting: hostMap.reporting || 0, silent_15m_to_1d: hostMap.silent_15m_to_1d || 0, silent_over_1d: hostMap.silent_over_1d || 0, note: 'By agent heartbeat. A silent host is not a quiet host.' },
      dead_letters_24h: { rows: list(dl), total: list(dl).reduce((a, r) => a + Number(r.n), 0), note: 'Records the ingest service rejected or could not parse in the last 24 hours (parser / schema failures).', error: dl.error || null },
      feeds: list(feeds).map((r) => ({ ...r, stale: Number(r.age_days) > 7 })), ueba_runs: list(ueba), ueba_available: !ueba.error,
      retention: { oldest_event: b.oldest || null, newest_event: b.newest || null, held_days: heldDays, events_total: b.total != null ? Number(b.total) : null, configured_days: c.retentionDays || null,
        note: c.retentionDays ? `Events older than ${c.retentionDays} days are removed by a ClickHouse TTL (set when the table was created).` : 'The configured retention is not known to the API (set RETENTION_DAYS on the api service to what the migrations used). The oldest stored event above is what is actually held.' },
      not_verified: CATALOG.unverifiable });
  }));

  // ---- correlation review signals (explainable, thresholds from the environment). Contributing events and the reason are always included.
  app.get('/soc/correlations', ...h('read', async (req) => {
    const w = where(req, alSpec); const c = CFG(); const pr = await probe(); const s = scopeOf(req);
    const safe = async (sql, p) => { try { return await ch.query(sql, p); } catch (e) { return { error: String(e.message || e).slice(0, 200) }; } };
    const [ueba, proc, fim, prox] = await Promise.all([
      safe(`SELECT finding_id, ts, detection, user, hostname, score, severity, confidence, title FROM siem.ueba_findings FINAL WHERE ts >= {t_from:DateTime64(3)} AND ts <= {t_to:DateTime64(3)} AND detection IN ('new_login_source', 'unusual_login_hour') ${s.asset ? 'AND asset_id = {f_asset:String}' : ''} ORDER BY score DESC LIMIT {lim:UInt32}`, { ...w.params, lim: c.maxRows }),
      ch.query(`SELECT alert_id, ts, level, rule_id, description, hostname, user, process FROM siem.alerts WHERE ${w.sql} AND ${CLASS.process.sql} ORDER BY level DESC, ts DESC LIMIT {lim:UInt32}`, { ...w.params, lim: c.maxRows }),
      ch.query(`SELECT path, any(hostname) AS hostname, count() AS n, uniqExact(asset_id) AS hosts, max(ts) AS last, groupUniqArray(3)(change_type) AS kinds FROM siem.fim_events WHERE ${where(req, { ts: 'ts', asset: 'asset_id', synthetic: 'synthetic' }).sql} AND is_baseline = 0 GROUP BY path ORDER BY n DESC LIMIT {lim:UInt32}`, { ...where(req, { ts: 'ts', asset: 'asset_id', synthetic: 'synthetic' }).params, lim: c.maxRows }),
      ch.query(`SELECT asset_id, any(hostname) AS hostname, groupArray(100)((toUnixTimestamp64Milli(ts), alert_id, cls, description)) AS alerts FROM (SELECT asset_id, hostname, ts, alert_id, description,
          multiIf(${NETWORK_SQL}, 'network', ${CLASS.process.sql} OR ${CLASS.malware.sql} OR ${CLASS.integrity.sql} OR ${CLASS.privilege.sql}, 'endpoint', '') AS cls FROM siem.alerts WHERE ${w.sql} AND asset_id != '') WHERE cls != '' GROUP BY asset_id HAVING countIf(cls = 'network') > 0 AND countIf(cls = 'endpoint') > 0 LIMIT 500`, w.params),
    ]);
    const proximityRows = proximity(prox.map((r) => ({ asset_id: r.asset_id, hostname: r.hostname, alerts: (r.alerts || []).map((a) => [Number(a[0]), a[1], a[2], a[3]]) })), c.proxWindowMin).slice(0, c.maxRows);
    return envelope(req, { ...panelMeta('so.correlation', pr), thresholds: { fail_min: c.failMin, fail_window_min: c.failWindowMin, proximity_window_min: c.proxWindowMin, note: 'Configurable: SOC_FAIL_MIN, SOC_FAIL_WINDOW_MIN, SOC_PROX_WINDOW_MIN.' },
      label: 'Review signals: each joins several events and says why. They are statistical or rule-based observations to look at, not evidence of compromise.',
      failed_then_success: { see: '/soc/auth', note: 'Shown with the authentication panel (same scope).' },
      unusual_login: { available: !ueba.error, error: ueba.error || null, rows: Array.isArray(ueba) ? ueba : [], note: 'From UEBA: a login source address or hour that is new for that account compared with its own history. A new address is not a location. Needs UEBA_MODE shadow or alerts and enough history.', link: '#/ueba' },
      suspicious_process: proc.map((r) => ({ ...r, hunt: hunt(s, 'alerts', `rule_id:${dq(r.rule_id)}`) })), integrity_changes: fim.map((r) => ({ ...r, n: Number(r.n), hosts: Number(r.hosts) })),
      endpoint_and_network: proximityRows.map((r) => ({ ...r, window_min: c.proxWindowMin, reason: `An endpoint alert and a threat-intelligence match on ${r.hostname || r.asset_id} ${Math.round(r.gap_s / 60) || '<1'} minute(s) apart (window ${c.proxWindowMin} min). Related in time, not proven to be related in cause.` })) });
  }));

  // ---- audit history (administrators only): what the audit log actually records
  app.get('/soc/audit', ...h('admin', async (req) => {
    const t = timeRange(req); const c = CFG();
    const [by, recent] = await Promise.all([
      ch.query('SELECT action AS k, count() AS n, max(ts) AS last FROM siem.audit_log WHERE ts >= {t_from:DateTime64(3)} AND ts <= {t_to:DateTime64(3)} GROUP BY k ORDER BY n DESC LIMIT 30', t.params),
      ch.query("SELECT ts, user, role, action, resource, outcome FROM siem.audit_log WHERE ts >= {t_from:DateTime64(3)} AND ts <= {t_to:DateTime64(3)} AND (startsWith(action, 'alert.') OR startsWith(action, 'ioc.') OR startsWith(action, 'ai.detection') OR startsWith(action, 'ueba.') OR startsWith(action, 'response.') OR startsWith(action, 'admin.')) ORDER BY ts DESC LIMIT {lim:UInt32}", { ...t.params, lim: c.maxRows * 3 }),
    ]);
    return { scope_text: `${t.from} to ${t.to} UTC`, by_action: by, recent, note: 'The audit log records logins, triage, feedback, allowlist and detection-review changes, response requests and administration. Reading events or alerts is NOT recorded.', not_verified: CATALOG.unverifiable };
  }));
};
module.exports._pure = { scopeText, sourceState, panelState, failThenSuccess, proximity, CLASS, STATE_NOTE, dq };
module.exports._resetCache = () => { probeCache = null; };
module.exports._catalog = CATALOG;
