'use strict';
// MITRE ATT&CK mapping: reads alerts, incidents, behaviour findings and response actions. Read-only. A source that fails is "unavailable"; a limited one is "partial".
const ch = require('../ch');
const M = require('../recommend/model');
const recCollect = require('../recommend/collect');
const { reasonFor } = require('../report/collect');
const { readTelemetry } = require('../owasp/collect');
const A = require('./model');
const { clip, plural, bandOf, iso, LINK } = M;

const LIMIT = 5000;
const STRICT = " SETTINGS read_overflow_mode = 'throw', result_overflow_mode = 'throw', timeout_overflow_mode = 'throw'";
const q = (sql, params) => ch.query(sql + STRICT, params);
const hostOf = (id, name) => (id || name ? [{ id: id || '', name: name || id }] : []);

async function compute(range, asset = '', demo = '', now = Date.now()) {
  const w = recCollect.windowOf(range, now); const p = { a: ch.ts(new Date(w.from_ms)), b: ch.ts(new Date(w.to_ms)), ...(asset ? { asset } : {}) };
  const only = asset ? ' AND asset_id = {asset:String}' : ''; const syn = demo === 'hide' ? ' AND synthetic = 0' : demo === 'only' ? ' AND synthetic = 1' : '';
  const byTechnique = new Map(); const add = (t, item) => (byTechnique.get(t) || byTechnique.set(t, []).get(t)).push(item);
  const unmapped = []; const coverage = []; const cover = (key, label, state, detail) => coverage.push({ key, label, state, detail });
  async function source(key, label, fn) {
    try { let rows = await fn(); const partial = rows.length > LIMIT; if (partial) rows = rows.slice(0, LIMIT); cover(key, label, partial ? 'partial' : 'ok', partial ? `Only the first ${LIMIT} groups were read: choose a shorter range or one host.` : plural(rows.length, 'record group') + ' read.'); return rows; }
    catch (e) { console.error(`attack: ${key} failed:`, String(e.message).slice(0, 300)); cover(key, label, 'unavailable', `Not checked, because ${reasonFor(e)}.`); return null; }
  }
  const alerts = await source('alerts', 'Alerts', () => q(`SELECT a.rule_id AS rule_id, a.asset_id AS asset_id, a.mitre_ids AS techniques, any(a.hostname) AS host_name, argMax(a.description, a.level) AS rule_name, max(a.level) AS max_level, count() AS n,
      countIf(s.st = 'false_positive') AS n_fp, countIf(s.st = 'resolved') AS n_resolved, toString(min(a.ts)) AS first_at, toString(max(a.ts)) AS last_at, argMax(a.alert_id, a.ts) AS latest_id
    FROM (SELECT * FROM siem.alerts FINAL WHERE ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)}${only}${syn}) AS a
    LEFT JOIN (SELECT alert_id, argMax(status, updated_ts) AS st FROM siem.alert_status GROUP BY alert_id) AS s ON s.alert_id = a.alert_id
    GROUP BY a.rule_id, a.asset_id, a.mitre_ids ORDER BY max_level DESC, n DESC, a.rule_id, a.asset_id LIMIT ${LIMIT + 1}`, p));
  for (const r of alerts || []) {
    const n = Number(r.n); const fp = Number(r.n_fp); const res = Number(r.n_resolved); const open = n - fp - res;
    const item = { source: 'alerts', rule: r.rule_id, title: clip(r.rule_name || r.rule_id, 180), severity: bandOf(Number(r.max_level)), count: n, status: open > 0 ? 'open' : res > 0 ? 'resolved' : 'false_positive', open: open > 0,
      summary: `${plural(n, 'alert')} of rule ${r.rule_id}, highest level ${r.max_level}; ${open} open or untriaged, ${res} resolved, ${fp} false positive`, hosts: hostOf(r.asset_id, r.host_name), first_ts: iso(r.first_at), last_ts: iso(r.last_at),
      links: [{ label: 'Latest alert', href: LINK.alert(r.latest_id) }, { label: 'All alerts of this rule', href: LINK.rule(r.rule_id, w.range) }] };
    const ids = (r.techniques || []).filter((t) => A.ID.test(t));
    if (!ids.length) unmapped.push({ ...item, relation: 'unmapped', why: 'The detection rule names no ATT&CK technique.' });
    for (const t of ids) add(t, { ...item, ...A.mappingOf('alerts', r.rule_id) });
  }
  const ueba = await source('ueba', 'Behaviour anomalies (UEBA)', () => q(`SELECT f.finding_id AS finding_id, f.detection AS detection, f.asset_id AS asset_id, f.hostname AS host_name, f.title AS finding_title, f.severity AS sev, f.mitre_ids AS techniques, s.st AS state, toString(f.first_seen) AS first_at, toString(f.ts) AS last_at
    FROM (SELECT * FROM siem.ueba_findings FINAL WHERE ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)}${only}${syn}) AS f LEFT JOIN (SELECT finding_id, status AS st FROM siem.ueba_finding_status FINAL) AS s ON s.finding_id = f.finding_id ORDER BY f.ts DESC LIMIT ${LIMIT + 1}`, p));
  for (const r of ueba || []) {
    const status = ['false_positive', 'expected'].includes(r.state) ? 'false_positive' : r.state === 'resolved' ? 'resolved' : 'open';
    const item = { source: 'ueba', rule: r.detection, title: clip(r.finding_title, 180), severity: M.SEVERITIES.includes(r.sev) ? r.sev : 'low', count: 1, status, open: status === 'open', summary: `UEBA finding ${r.finding_id} (anomaly)`, hosts: hostOf(r.asset_id, r.host_name), first_ts: iso(r.first_at), last_ts: iso(r.last_at), links: [{ label: 'UEBA', href: LINK.ueba() }] };
    const ids = (r.techniques || []).filter((t) => A.ID.test(t));
    if (!ids.length) unmapped.push({ ...item, relation: 'unmapped', why: 'The anomaly names no technique.' });
    for (const t of ids) add(t, { ...item, ...A.mappingOf('ueba') });
  }
  const incidents = await source('incidents', 'Incidents', () => q(`SELECT m.incident_id AS incident_id, arrayJoin(m.mitre_ids) AS technique, count() AS n, groupUniqArray(20)((m.asset_id, m.hostname)) AS member_hosts, groupUniqArray(8)(m.rule_id) AS rules, any(i.title) AS incident_title, any(i.severity) AS sev, any(s.st) AS state, toString(any(i.first_ts)) AS first_at, toString(any(i.last_ts)) AS last_at
    FROM (SELECT * FROM siem.incident_members FINAL WHERE 1${only}) AS m INNER JOIN (SELECT * FROM siem.incidents FINAL WHERE merged_into = '' AND last_ts >= {a:DateTime64(3)} AND last_ts <= {b:DateTime64(3)}${syn}) AS i ON i.incident_id = m.incident_id
    LEFT JOIN (SELECT incident_id, argMax(new_status, ts) AS st FROM siem.incident_actions WHERE new_status != '' GROUP BY incident_id) AS s ON s.incident_id = m.incident_id GROUP BY m.incident_id, technique ORDER BY m.incident_id, technique LIMIT ${LIMIT + 1}`, p));
  for (const r of incidents || []) {
    if (!A.ID.test(r.technique)) continue;
    const st = r.state || 'new'; const status = st === 'resolved' ? 'resolved' : st === 'dismissed' ? 'false_positive' : 'open';
    add(r.technique, { source: 'incidents', rule: (r.rules || []).join(', '), title: `Incident ${r.incident_id}: ${clip(r.incident_title, 150)}`, severity: M.SEVERITIES.includes(r.sev) ? r.sev : 'medium', count: Number(r.n), status, open: status === 'open',
      summary: `${plural(r.n, 'member alert')} naming this technique; incident status ${st}`, hosts: (r.member_hosts || []).flatMap(([id, name]) => hostOf(id, name)), first_ts: iso(r.first_at), last_ts: iso(r.last_at), links: [{ label: 'Incident', href: LINK.incident(r.incident_id) }], ...A.mappingOf('incidents') });
  }
  // response activity: inherits the techniques of the alert it was raised from, or of its incident's member alerts
  const actions = await source('response', 'Response actions', () => q(`SELECT action_id, action, target, status, alert_id, incident_id, asset_id, hostname, requested_by, toString(created_ts) AS first_at, toString(updated_ts) AS last_at FROM siem.response_actions FINAL WHERE updated_ts >= {a:DateTime64(3)} AND updated_ts <= {b:DateTime64(3)}${only}${syn} ORDER BY updated_ts DESC LIMIT ${LIMIT + 1}`, p)
    .catch((e) => { if (!/incident_id/.test(String(e.message))) throw e; return q(`SELECT action_id, action, target, status, alert_id, '' AS incident_id, asset_id, hostname, requested_by, toString(created_ts) AS first_at, toString(updated_ts) AS last_at FROM siem.response_actions FINAL WHERE updated_ts >= {a:DateTime64(3)} AND updated_ts <= {b:DateTime64(3)}${only}${syn} ORDER BY updated_ts DESC LIMIT ${LIMIT + 1}`, p); }));
  if (actions && actions.length) {
    const ofAlert = new Map(); const ofIncident = new Map(); let linkFailed = false;
    try {
      const ids = [...new Set(actions.map((x) => x.alert_id).filter(Boolean))]; const inc = [...new Set(actions.map((x) => x.incident_id).filter(Boolean))];
      if (ids.length) for (const r of await q('SELECT alert_id, mitre_ids FROM siem.alerts FINAL WHERE alert_id IN {ids:Array(String)}', { ids: ids.slice(0, 1000) })) ofAlert.set(r.alert_id, r.mitre_ids || []);
      if (inc.length) for (const r of await q('SELECT incident_id, groupUniqArrayArray(30)(mitre_ids) AS techniques FROM siem.incident_members FINAL WHERE incident_id IN {ids:Array(String)} GROUP BY incident_id', { ids: inc.slice(0, 1000) })) ofIncident.set(r.incident_id, r.techniques || []);
    } catch (e) { linkFailed = true; console.error('attack: response links failed:', String(e.message).slice(0, 200)); coverage.find((c) => c.key === 'response').state = 'partial'; }
    for (const r of actions) {
      const ids = [...new Set([...(ofAlert.get(r.alert_id) || []), ...(ofIncident.get(r.incident_id) || [])])].filter((t) => A.ID.test(t));
      const item = { source: 'response', rule: r.action, title: `Response action ${r.action_id}: ${clip(r.action.replace(/_/g, ' '), 40)} on ${clip(r.target, 80)}`, severity: '', count: 1, status: r.status, open: ['requested', 'approved'].includes(r.status), summary: `requested by ${clip(r.requested_by, 60)}, status ${r.status}`, hosts: hostOf(r.asset_id, r.hostname), first_ts: iso(r.first_at), last_ts: iso(r.last_at), links: [{ label: 'Response Actions', href: LINK.response() }] };
      if (!ids.length) unmapped.push({ ...item, relation: 'unmapped', why: linkFailed ? 'Its linked records could not be read.' : 'It is not linked to an alert or incident that names a technique.' });
      for (const t of ids) add(t, { ...item, ...A.mappingOf('response') });
    }
  }
  return { range: w.range, p, asset, generated: new Date(now).toISOString(), byTechnique, unmapped, coverage };
}

/** which kinds of telemetry arrive, for the coverage view: the OWASP checks plus Windows events and process snapshots */
async function telemetry(p, asset) {
  const out = await readTelemetry(p, asset); const only = asset ? ' AND asset_id = {asset:String}' : '';
  const check = async (key, sql) => { try { const rows = await q(sql, p); out[key] = rows.length ? { state: 'receiving', hosts: rows.length } : { state: 'none', hosts: 0 }; } catch (e) { console.error(`attack: telemetry ${key} failed:`, String(e.message).slice(0, 200)); out[key] = { state: 'unavailable', hosts: 0 }; } };
  await Promise.all([check('windows_events', `SELECT asset_id FROM siem.events WHERE ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)} AND (has(rule_groups, 'windows') OR positionCaseInsensitive(location, 'windows') > 0 OR position(data, '"windows"') > 0)${only} GROUP BY asset_id LIMIT 5000`),
    check('process_snapshots', `SELECT asset_id FROM siem.processes WHERE ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)}${only} GROUP BY asset_id LIMIT 5000`),
    // hosts whose agent reports an endpoint sensor (agent_status.sensors, migration 037): what the sensor-health detections (sx-hlth-*) need. Before the migration the query fails and coverage says 'unknown', not 'none'.
    check('endpoint_sensor', `SELECT asset_id FROM siem.agent_status FINAL WHERE sensors != '' AND reported_ts >= {a:DateTime64(3)} AND reported_ts <= {b:DateTime64(3)}${only} GROUP BY asset_id LIMIT 5000`)]);
  return out;
}
const cache = new Map();
async function get(range, asset, demo, fresh = false) {
  const key = [recCollect.windowOf(range).range, asset, demo].join('|'); const hit = cache.get(key);
  if (!fresh && hit && Date.now() - hit.at < 60000) return hit.value;
  if (cache.size > 40) cache.clear();
  const value = compute(range, asset, demo); cache.set(key, { at: Date.now(), value });
  try { return await value; } catch (e) { cache.delete(key); throw e; }
}
const clearCache = () => cache.clear();
module.exports = { compute, get, telemetry, clearCache, LIMIT };
