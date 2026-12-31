'use strict';
// Recommendations: reading the stored data and putting the recommendations together. Read-only. As in the reports, every query tells ClickHouse to FAIL rather than return part of an answer.
// Each data source reports how it went ("coverage"): ok, empty (searched, nothing stored) or unavailable (could not be read). A category whose source failed produces no recommendations
// AND says so; the page never reads silence as "no problems".
const VF = require('./vulnfindings');
const ch = require('../ch');
const attrs = require('../assetattrs');
const ports = require('../routes/ports').helpers;
const { reasonFor } = require('../report/collect');
const M = require('./model');
const R = require('./rules');
const { blastRadius } = require('./blast');

const STRICT = " SETTINGS read_overflow_mode = 'throw', result_overflow_mode = 'throw', timeout_overflow_mode = 'throw'";
const q = (sql, params) => ch.query(sql + STRICT, params);
const RANGES = { '24h': 86400, '7d': 7 * 86400, '30d': 30 * 86400 };
const PER_CATEGORY = 25;
const DEEP_PER_CATEGORY = 500;        // how far down the Slack notifier reads; a finding it posted must also open from its link
const MAX_LINK_VALUES = 200;

function windowOf(range, now = Date.now()) {
  const key = Object.prototype.hasOwnProperty.call(RANGES, range) ? range : '7d';
  return { range: key, from_ms: now - RANGES[key] * 1000, to_ms: now };
}

// perCategory: how many per category are listed (the page: 25). The Slack notifier asks for far more, so that no finding is left out because of the page's limit.
async function compute(range, now = Date.now(), { perCategory = PER_CATEGORY, internal = false } = {}) {
  const w = windowOf(range, now); const p = { a: ch.ts(new Date(w.from_ms)), b: ch.ts(new Date(w.to_ms)) };
  const inRange = (c) => `${c} >= {a:DateTime64(3)} AND ${c} <= {b:DateTime64(3)}`;
  const coverage = []; const notes = []; const recs = [];
  const cover = (key, label, state, detail) => coverage.push({ key, label, state, detail });
  /** run a source: -> rows, or null when unavailable (recorded) */
  async function source(key, label, fn, emptyText, okText) {
    try { const rows = await fn(); cover(key, label, rows.length ? 'ok' : 'empty', rows.length ? (okText ? okText(rows) : '') : emptyText); return rows; }
    catch (e) { console.error(`recommendations: ${key} failed:`, String(e.message).slice(0, 300)); cover(key, label, 'unavailable', `Not checked, because ${reasonFor(e)}.`); return null; }
  }
  const count = async (sql, params) => Number((await q(sql, params))[0].n);
  async function volume(key, label, sql, params, emptyText) {
    return source(key, label, async () => { const n = await count(sql, params); return n ? [{ n }] : []; }, emptyText, (r) => `${M.plural(r[0].n, 'record')} read from the time range.`);
  }

  // ---------------------------------------------------------------- inventory used everywhere
  const assetRows = await source('assets', 'Hosts and assets', () => q('SELECT asset_id, anyLast(hostname) AS hostname, anyLast(kind) AS kind, anyLast(ips) AS ips, anyLast(agent_version) AS agent_version, anyLast(agent_runtime) AS agent_runtime, anyLast(os_name) AS os_name, toString(max(last_seen)) AS seen_at, toString(max(last_heartbeat)) AS heartbeat_at FROM siem.assets GROUP BY asset_id LIMIT 5000'), 'No hosts are known yet. Enroll an agent first.');
  let attributes = new Map(); let attrsAvailable = true;
  try { const at = await attrs.all(); attributes = at.map; attrsAvailable = at.available !== false; cover('attributes', 'Host criticality and environment', at.available === false ? 'unavailable' : at.map.size ? 'ok' : 'empty', at.available === false ? attrs.MSG : at.map.size ? '' : 'Not set for any host, so business importance is unknown.'); }
  catch (e) { attrsAvailable = false; cover('attributes', 'Host criticality and environment', 'unavailable', `Not checked, because ${reasonFor(e)}.`); }
  const ctx = { attrsAvailable, range: w.range, assets: new Map((assetRows || []).map((a) => [a.asset_id, a])), attributes, members: new Map() };

  await volume('events', 'Security events', `SELECT count() AS n FROM siem.events WHERE ${inRange('ts')}`, p, 'No events are stored for this time range. Findings that need events cannot be made, and relationships between hosts cannot be checked.');
  await volume('alerts', 'Alerts', `SELECT count() AS n FROM siem.alerts WHERE ${inRange('ts')}`, p, 'No alerts are stored for this time range.');

  // ---------------------------------------------------------------- incidents
  const openStatus = "if(s.a_status = '', 'new', s.a_status)";
  const incidentRows = await source('incidents', 'Incidents', () => q(`SELECT i.incident_id AS incident_id, i.title AS title, i.severity AS severity, i.confidence AS confidence, i.alert_count AS alert_count, toString(i.first_ts) AS first_ts, toString(i.last_ts) AS last_ts, ${openStatus} AS status
    FROM (SELECT * FROM siem.incidents FINAL WHERE merged_into = '' AND ${inRange('last_ts')}) AS i LEFT JOIN (SELECT incident_id, argMax(new_status, ts) AS a_status FROM siem.incident_actions WHERE new_status != '' GROUP BY incident_id) AS s ON s.incident_id = i.incident_id
    WHERE ${openStatus} IN ('new', 'investigating', 'escalated') AND i.severity IN ('medium', 'high', 'critical') ORDER BY indexOf(['medium','high','critical'], i.severity) DESC, i.last_ts DESC LIMIT 1000`, p), 'No open incident of medium severity or higher has activity in this time range.');
  const shownIncidents = (incidentRows || []).slice(0, perCategory); let inIncident = [];
  if (incidentRows && incidentRows.length) {
    try {
      const rows = await q('SELECT incident_id, alert_id, toString(ts) AS ts, rule_id, level, asset_id, hostname, user, src_ip, process, description FROM siem.incident_members FINAL WHERE incident_id IN {ids:Array(String)} ORDER BY ts LIMIT 200 BY incident_id', { ids: shownIncidents.map((i) => i.incident_id) });
      for (const r of rows) (ctx.members.get(r.incident_id) || ctx.members.set(r.incident_id, []).get(r.incident_id)).push(r);
      inIncident = [...new Set((await q('SELECT alert_id FROM siem.incident_members WHERE incident_id IN {ids:Array(String)} LIMIT 5000', { ids: incidentRows.map((i) => i.incident_id) })).map((r) => r.alert_id))];
    } catch (e) { cover('incident_members', 'Alerts inside incidents', 'unavailable', `Not read, because ${reasonFor(e)}.`); }
    recs.push(...R.incidents(shownIncidents, ctx));
    notes.push('Alerts that belong to a listed open incident are not repeated as separate alert recommendations.');
  }

  // ---------------------------------------------------------------- alerts that are not closed by triage and not covered by an open incident
  const base = `FROM (SELECT * FROM siem.alerts FINAL WHERE ${inRange('ts')} AND alert_id NOT IN {covered:Array(String)}) AS a LEFT JOIN (SELECT alert_id, argMax(status, updated_ts) AS st FROM siem.alert_status GROUP BY alert_id) AS s ON s.alert_id = a.alert_id WHERE s.st NOT IN ('false_positive', 'resolved')`;
  const ap = { ...p, covered: inIncident };
  const auth = await source('credential', 'Untriaged credential-access alerts', () => q(`SELECT a.asset_id AS asset_id, any(a.hostname) AS hostname, count() AS n, max(a.level) AS max_level, toString(min(a.ts)) AS first_at, toString(max(a.ts)) AS last_at,
      groupUniqArray(20)(a.user) AS users, groupUniqArray(20)(a.src_ip) AS srcs, groupUniqArray(6)(a.rule_id) AS rules ${base} AND has(a.mitre_tactics, 'credential-access') GROUP BY a.asset_id ORDER BY max_level DESC, n DESC LIMIT 200`, ap), 'None in this time range outside the listed incidents.');
  if (auth && auth.length) {
    const s = await q(`SELECT a.asset_id AS asset_id, a.alert_id AS alert_id, toString(a.ts) AS ts, a.rule_id AS rule_id, a.level AS level, a.description AS description, a.hostname AS hostname ${base} AND has(a.mitre_tactics, 'credential-access') AND a.asset_id IN {ids:Array(String)} ORDER BY a.ts DESC LIMIT 8 BY a.asset_id`, { ...ap, ids: auth.slice(0, 60).map((r) => r.asset_id) }).catch(() => []);
    recs.push(...R.authentication(auth, ctx, groupBy(s, 'asset_id')));
  }
  const det = await source('detections', 'Untriaged high and critical alerts', () => q(`SELECT a.rule_id AS rule_id, any(a.description) AS description, count() AS n, max(a.level) AS max_level, uniqExact(a.asset_id) AS host_count, groupUniqArray(30)((a.asset_id, a.hostname)) AS hosts,
      groupUniqArray(15)(a.user) AS users, groupUniqArray(15)(a.src_ip) AS srcs, groupUniqArray(8)(a.process) AS processes, arrayDistinct(arrayFlatten(groupUniqArray(10)(a.mitre_tactics))) AS tactics, toString(min(a.ts)) AS first_at, toString(max(a.ts)) AS last_at
      ${base} AND a.level >= 10 AND NOT has(a.mitre_tactics, 'credential-access') GROUP BY a.rule_id ORDER BY max_level DESC, n DESC LIMIT 200`, ap), 'None in this time range outside the listed incidents.');
  if (det && det.length) {
    const s = await q(`SELECT a.alert_id AS alert_id, toString(a.ts) AS ts, a.rule_id AS rule_id, a.level AS level, a.description AS description, a.hostname AS hostname, a.asset_id AS asset_id ${base} AND a.level >= 10 AND a.rule_id IN {rules:Array(String)} ORDER BY a.ts DESC LIMIT 6 BY a.rule_id`, { ...ap, rules: det.slice(0, perCategory).map((r) => r.rule_id) }).catch(() => []);
    recs.push(...R.detections(det, ctx, groupBy(s, 'rule_id')));
  }

  const ioc = await source('threat_intel', 'Threat-intelligence matches', () => q(`SELECT ioc_type, ioc_value, count() AS n, max(severity) AS max_level, max(confidence) AS confidence, uniqExact(asset_id) AS host_count, groupUniqArray(30)((asset_id, hostname)) AS hosts, groupUniqArray(5)(feed) AS feeds,
      groupArray(8)(event_id) AS event_ids, toString(min(ts)) AS first_at, toString(max(ts)) AS last_at FROM siem.ioc_matches WHERE ${inRange('ts')} AND ioc_value NOT IN (SELECT value FROM siem.ioc_allowlist FINAL WHERE removed = 0) GROUP BY ioc_type, ioc_value HAVING max_level >= 7 ORDER BY max_level DESC, n DESC LIMIT 200`, p), 'No indicator from a loaded feed matched telemetry in this time range. With no feed loaded, nothing can match.');
  if (ioc) recs.push(...R.threatIntel(ioc, ctx));

  // ---------------------------------------------------------------- vulnerabilities: the current state from the latest scan of each host and image
  const vuln = await source('vulnerabilities', 'Vulnerability findings', async () => {
    const { VULN_CTE } = require('../routes/intel');
    return q(`${VULN_CTE} SELECT package, scope, count() AS n, uniqExact(cve_id) AS cve_count, groupUniqArray(50)(cve_id) AS cves, uniqExact(asset_id) AS host_count, groupUniqArray(30)((asset_id, hostname)) AS hosts, groupUniqArray(6)(installed) AS installed,
        groupUniqArray(6)(fixed_version) AS fixed, groupUniqArray(10)(image) AS images, max(cvss) AS max_cvss, argMax(severity, indexOf(['low','medium','high','critical'], severity)) AS worst, countIf(exploit_known = 1) AS exploited, countIf(patch_available = 1) AS patchable,
        countIf(startsWith(cve_id, 'UBUNTU-') OR startsWith(cve_id, 'DEBIAN-') OR startsWith(cve_id, 'ALPINE-') OR startsWith(cve_id, 'RHSA-') OR startsWith(cve_id, 'DLA-') OR startsWith(cve_id, 'DSA-')) AS distro, toString(min(first_seen)) AS first_at, toString(max(last_seen)) AS last_at
        FROM f WHERE status IN ('open', 'in_progress', 'acknowledged') AND (severity IN ('critical', 'high') OR exploit_known = 1) GROUP BY package, scope ORDER BY exploited > 0 DESC, indexOf(['low','medium','high','critical'], worst) DESC, host_count DESC, max_cvss DESC LIMIT 200`);
  }, 'No open critical, high or known-exploited finding. This only covers hosts that send a software inventory and packages the loaded vulnerability feed knows.');
  if (vuln) recs.push(...R.vulnerabilities(vuln, ctx));

  // ---------------------------------------------------------------- listening ports: latest snapshot of the last 24 hours
  let listeners = null; let approved = [];
  try { [listeners, approved] = [await ports.listeners({}), await ports.approvedPorts().catch(() => [])]; cover('ports', 'Listening ports (latest snapshot)', listeners.length ? 'ok' : 'empty', listeners.length ? `${M.plural(new Set(listeners.map((l) => l.asset_id)).size, 'host')} sent a snapshot in the last 24 hours.` : 'No host sent a process and network snapshot in the last 24 hours, so open ports are unknown.'); }
  catch (e) { cover('ports', 'Listening ports (latest snapshot)', 'unavailable', `Not checked, because ${reasonFor(e)}.`); }
  if (listeners) {
    const groups = new Map();
    for (const l of listeners) {
      const a = ports.assess(l, approved); if (a.verdict !== 'risky') continue;
      const proto = l.proto.startsWith('udp') ? 'udp' : 'tcp'; const key = `${proto}/${l.port}`;
      const g = groups.get(key) || groups.set(key, { port: l.port, proto, service: a.service, why: a.why, action: a.recommendation, hosts: [], last_ts: '' }).get(key);
      if (!g.hosts.some((h) => h.asset_id === l.asset_id)) g.hosts.push({ asset_id: l.asset_id, hostname: l.hostname, ip: l.ip, process: l.process });
      const at = M.iso(l.ts); if (at > g.last_ts) g.last_ts = at;
    }
    recs.push(...R.exposure([...groups.values()].sort((a, b) => (b.port === 2375) - (a.port === 2375) || b.hosts.length - a.hosts.length), ctx));
  }

  // exposure of each vulnerable package: a listening process with its name, from the same snapshot as the ports above (a list filter; never a severity input)
  for (const r of recs) {
    if (r.category !== 'vulnerability') continue;
    const pkg = r.key.slice(r.key.indexOf('|') + 1); const scope = r.key.slice(0, r.key.indexOf('|'));
    Object.assign(r, VF.listFields(r.vuln_cves, r.known.hosts.list().map((x) => VF.exposureOf(pkg, x.id, scope, listeners).state)));
  }

  const conf = await source('configuration', 'Server, Docker and Kubernetes configuration checks', () => q(`SELECT check_id, any(title) AS title, argMax(severity, indexOf(['low','medium','high','critical'], severity)) AS top_severity, any(remediation) AS remediation, any(reference) AS reference, uniqExact(risk_id) AS resource_count,
      groupUniqArray(30)((cluster, namespace, resource_kind, resource_name, asset_id)) AS resources, toString(min(ts)) AS first_at, toString(max(ts)) AS last_at FROM siem.config_risks WHERE ${inRange('ts')} AND severity IN ('critical', 'high') GROUP BY check_id ORDER BY indexOf(['low','medium','high','critical'], top_severity) DESC, resource_count DESC LIMIT 100`, p),
    'No critical or high check failed in this time range. A platform that sends no configuration data is not checked.');
  if (conf) recs.push(...R.configuration(conf, ctx));

  const fim = await source('integrity', 'File integrity changes', () => q(`SELECT asset_id, any(hostname) AS hostname, count() AS n, uniqExact(path) AS path_count, groupUniqArray(15)(path) AS paths, groupUniqArray(8)(user) AS users, max(severity) AS max_level, toString(min(ts)) AS first_at, toString(max(ts)) AS last_at
      FROM siem.fim_events WHERE ${inRange('ts')} AND is_baseline = 0 AND severity >= 10 GROUP BY asset_id ORDER BY max_level DESC, n DESC LIMIT 100`, p), 'No high-severity change to a monitored file in this time range.');
  if (fim && fim.length) {
    const s = await q(`SELECT asset_id, event_id, toString(ts) AS ts, path, change_type FROM (SELECT asset_id, event_id, ts, path, change_type FROM siem.fim_events WHERE ${inRange('ts')} AND is_baseline = 0 AND severity >= 10) ORDER BY ts DESC LIMIT 6 BY asset_id`, p).catch(() => []);
    recs.push(...R.integrity(fim, ctx, groupBy(s, 'asset_id')));
  }

  // ---------------------------------------------------------------- agent health: silent hosts and sources the agent cannot read
  const SILENT_H = 24;
  const hostRows = (assetRows || []).filter((a) => a.kind === 'host' && M.dbMs(a.seen_at) !== null);
  const silent = hostRows.filter((a) => now - M.dbMs(a.seen_at) > SILENT_H * 3600000);
  // is data arriving from other hosts? A platform-wide stop looks like many silent hosts, and then silence says little about any one agent
  ctx.ingest = { checked_ms: now, hosts: hostRows.length, recent: hostRows.filter((a) => now - M.dbMs(a.seen_at) <= 15 * 60000).length, newest_ms: hostRows.reduce((m, a) => Math.max(m, M.dbMs(a.seen_at)), 0) || null, silent_hours: SILENT_H };
  const srcErr = await source('agent_health', 'Agent log source health', () => q(`SELECT asset_id, hostname, source, state, detail, toString(reported_ts) AS reported_at FROM siem.log_source_health FINAL WHERE state IN ('permission_denied', 'error') AND reported_ts > now() - INTERVAL 7 DAY ORDER BY asset_id, source LIMIT 500`),
    'No agent reports a log source it cannot read. Agents that do not send source health are not covered.');
  if (assetRows) recs.push(...R.agentHealth(silent, srcErr || [], ctx));

  const pending = await source('response', 'Response actions', () => q(`SELECT action_id, toString(created_ts) AS created_at, toString(updated_ts) AS updated_at, action, target, impact, status, requested_by, reason, asset_id, hostname, alert_id FROM siem.response_actions FINAL WHERE status IN ('requested', 'approved') AND updated_ts < now() - INTERVAL 1 HOUR ORDER BY created_ts DESC LIMIT 100`), 'No response action has been waiting for more than an hour.');
  if (pending) recs.push(...R.pendingResponses(pending, ctx));

  const ueba = await source('behaviour', 'User and entity behaviour anomalies (UEBA)', () => q(`SELECT finding_id, toString(ts) AS at, toString(first_seen) AS first_at, title, reason, severity, confidence, asset_id, hostname, user, evidence_ids FROM siem.ueba_findings FINAL WHERE ${inRange('ts')} AND severity IN ('medium', 'high')
      AND finding_id NOT IN (SELECT finding_id FROM siem.ueba_finding_status FINAL WHERE status IN ('resolved', 'false_positive', 'expected')) ORDER BY indexOf(['low','medium','high'], severity) DESC, ts DESC LIMIT 100`, p), 'No open medium or high anomaly. UEBA needs enough history before it can report anything.');
  if (ueba) recs.push(...R.behaviour(ueba, ctx));

  // ---------------------------------------------------------------- limit per category, then blast radius for what is listed
  recs.sort(R.sortDefault);
  const kept = []; const dropped = {}; const seen = {};
  for (const r of recs) { seen[r.category] = (seen[r.category] || 0) + 1; if (seen[r.category] <= perCategory) kept.push(r); else dropped[r.category] = (dropped[r.category] || 0) + 1; }
  if (incidentRows && incidentRows.length > perCategory) dropped.incident = incidentRows.length - perCategory;
  for (const [c, n] of Object.entries(dropped)) notes.push(`${M.CATEGORIES[c]}: ${M.plural(n, 'further item')} not listed (only the ${perCategory} ranked highest are shown). Use the matching console page to see everything.`);

  const links = await relationships(kept, ctx, p, listeners, inRange, cover);
  const items = kept.map((r) => finish(r, blastRadius(r, ctx, links), w));
  return { range: w.range, window: { from: new Date(w.from_ms).toISOString(), to: new Date(w.to_ms).toISOString() }, generated: new Date(now).toISOString(), items, coverage, notes, hostNames: (assetRows || []).map((a) => a.hostname).filter(Boolean),
    ...(internal ? { internal: { ctx, p, covered: inIncident, listeners, approved } } : {}) };      // for the per-host Slack records (notify/hosts.js); never sent to a browser
}

const groupBy = (rows, key) => { const m = new Map(); for (const r of rows) (m.get(r[key]) || m.set(r[key], []).get(r[key])).push(r); return m; };

/** the observed links between entities, read once for all recommendations */
async function relationships(recs, ctx, p, listeners, inRange, cover, { maxValues = MAX_LINK_VALUES } = {}) {
  const allUsers = [...new Set(recs.flatMap((r) => r.known.users.list().map((u) => u.id)).filter((u) => !M.isGenericUser(u)))]; const users = allUsers.slice(0, maxValues);
  const allSrcs = [...new Set(recs.flatMap((r) => r.known.sources.list().map((s) => s.id)).filter((ip) => !/^(127\.|::1$|0\.0\.0\.0$)/.test(ip)))]; const srcs = allSrcs.slice(0, maxValues);
  const skipped = { users: new Set(allUsers.slice(maxValues)), sources: new Set(allSrcs.slice(maxValues)) };       // not looked up: each affected item says so
  const failed = {}; const out = { userHosts: new Map(), srcHosts: new Map(), connections: [], ipOwner: new Map(), listeners: new Map(), snapshots: new Set(), failed, skipped };
  const addTo = (map, key, assetId, n) => { if (!assetId) return; const list = map.get(key) || map.set(key, []).get(key); const x = list.find((y) => y.asset_id === assetId); if (x) x.n += Number(n); else list.push({ asset_id: assetId, n: Number(n) }); };
  for (const [kind, values, column, map] of [['users', users, 'user', out.userHosts], ['sources', srcs, 'src_ip', out.srcHosts]]) {
    if (!values.length) continue;
    try {
      const [ev, al] = await Promise.all(['events', 'alerts'].map((t) => q(`SELECT ${column} AS k, asset_id, count() AS n FROM siem.${t} WHERE ${inRange('ts')} AND ${column} IN {v:Array(String)} GROUP BY k, asset_id LIMIT 5000`, { ...p, v: values })));
      for (const r of [...ev, ...al]) addTo(map, r.k, r.asset_id, r.n);
    } catch (e) { failed[kind] = reasonFor(e); }
  }
  // addresses -> the host that reports them; an address reported by two hosts (NAT, containers) identifies neither
  const owners = new Map(); for (const a of ctx.assets.values()) for (const ip of a.ips || []) if (!/^(127\.|169\.254\.|172\.17\.|::1$|fe80)/i.test(ip)) owners.set(ip, owners.has(ip) && owners.get(ip) !== a.asset_id ? '' : a.asset_id);
  for (const [ip, id] of owners) if (id) out.ipOwner.set(ip, id);
  try {
    const latest = 'SELECT asset_id, argMax(snapshot_id, ts) AS snapshot_id FROM siem.connections WHERE ts > now() - INTERVAL 24 HOUR GROUP BY asset_id';
    for (const r of await q(`SELECT asset_id FROM (${latest})`)) out.snapshots.add(r.asset_id);
    if (out.ipOwner.size) out.connections = await q(`SELECT DISTINCT c.asset_id AS asset_id, c.remote_ip AS remote_ip, c.remote_port AS remote_port, c.process AS process FROM siem.connections AS c INNER JOIN (${latest}) AS s ON c.asset_id = s.asset_id AND c.snapshot_id = s.snapshot_id WHERE c.remote_ip IN {ips:Array(String)} AND c.state != 'LISTEN' LIMIT 5000`, { ips: [...out.ipOwner.keys()].slice(0, 2000) });
    cover('connections', 'Network connections between hosts', out.snapshots.size ? 'ok' : 'empty', out.snapshots.size ? `${M.plural(out.snapshots.size, 'host')} sent a snapshot in the last 24 hours. Only the connections open at that moment are seen.` : 'No connection snapshot in the last 24 hours, so links between hosts over the network are unknown.');
  } catch (e) { failed.connections = reasonFor(e); cover('connections', 'Network connections between hosts', 'unavailable', `Not checked, because ${failed.connections}.`); }
  if (listeners) { for (const l of listeners) { const a = ports.assess(l, []); const list = out.listeners.get(l.asset_id) || out.listeners.set(l.asset_id, []).get(l.asset_id); const proto = l.proto.startsWith('udp') ? 'udp' : 'tcp'; if (!list.some((x) => x.port === l.port && x.proto === proto)) list.push({ port: l.port, proto, service: a.service, exposed: ports.exposure(l.ip) !== 'localhost' }); } }
  else failed.services = 'the listening-port data could not be read';
  cover('dependencies', 'Application and service dependencies', 'empty', 'Not collected by the platform. Effects on dependent applications are unknown for every recommendation.');
  return out;
}

/** one recommendation as the API returns it; evidenceHash changes when what supports it changes */
function finish(r, blast, w) {
  const { known, unknown, impact, ...rest } = r;
  const crypto = require('crypto');
  const evidenceHash = crypto.createHash('sha1').update(JSON.stringify([r.severity, r.evidence_total, blast.known.hosts.map((h) => h.id).sort(), blast.known.users.map((u) => u.id).sort(), r.time_basis === 'range' ? r.last_ts : ''])).digest('hex').slice(0, 16);
  return { ...rest, time_range: r.time_basis === 'current' ? 'Current state (latest scan or snapshot); the time range does not change it' : `Selected range: last ${w.range}`,
    impact: { confirmed: r.confirmed, potential: impact.potential, confirmed_note: 'Only what is listed here is recorded. No further impact is confirmed.' }, blast, evidenceHash };
}

// a short cache per replica: the list, the detail page and the actions of one visit use the same reading
const cache = new Map(); const TTL_MS = 60000;
async function get(range, { fresh = false, perCategory = PER_CATEGORY } = {}) {
  const w = windowOf(range).range; const key = w + '|' + perCategory; const hit = cache.get(key);
  if (!fresh && hit && Date.now() - hit.at < TTL_MS) return hit.value;
  const value = compute(w, Date.now(), { perCategory }); cache.set(key, { at: Date.now(), value: value });
  try { return await value; } catch (e) { cache.delete(key); throw e; }
}
const clearCache = () => cache.clear();

module.exports = { compute, get, clearCache, windowOf, relationships, RANGES, PER_CATEGORY, DEEP_PER_CATEGORY };
