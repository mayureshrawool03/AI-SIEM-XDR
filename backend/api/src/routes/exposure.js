'use strict';
// Potential exposure if a host were compromised (docs/exposure.md). Read-only, bounded and partial-tolerant: every source is read on its own with its own time limit, in parallel, and a source that fails
// is reported as failed instead of blocking the others. Nothing here changes a system, and nothing says a host IS compromised: compromise evidence (alerts, analyst conclusion) is read separately.
//   GET /exposure/incident?incident=ID                          the affected hosts of one incident (alert counts) and the analyst conclusion: small, fast, no graph
//   GET /exposure/host?asset=ID[&incident=ID][&range=24h|7d][&limit=N][&offset=N]     the analysis of one host (src/exposure/model.js)
// Authorization: `read`, like every investigation view. The repository has no tenant concept, so there is no tenant boundary beyond roles. Audited.
const ch = require('../ch');
const audit = require('../audit');
const attrs = require('../assetattrs');
const PI = require('../portinfo');
const ports = require('./ports');
const Mo = require('../incident/model');
const M = require('../recommend/model');
const X = require('../exposure/model');

const ASSET = /^[A-Za-z0-9._:\-]{1,120}$/; const INCIDENT = /^[A-Za-z0-9._-]{1,40}$/;
const RANGES = { '24h': 24, '7d': 168 };
const SRC_MS = Number(process.env.EXPOSURE_SOURCE_TIMEOUT_MS) > 0 ? Number(process.env.EXPOSURE_SOURCE_TIMEOUT_MS) : 9000;    // one source never holds the answer longer than this
const MAX_TUPLES = 5000; const MAX_LIMIT = 500; const DEFAULT_LIMIT = 200;
const missing = (e) => /UNKNOWN_TABLE|Code: 60\b|doesn't exist|does not exist/i.test(String((e && e.message) || e));
const denied = (e) => /ACCESS_DENIED|Code: 497\b/i.test(String((e && e.message) || e));
const q = (sql, params) => ch.query(sql, params, { timeoutMs: SRC_MS, settings: { max_execution_time: Math.max(2, Math.floor(SRC_MS / 1000) - 1) } });

/** runs one source: -> { ok, value, state, error, ms }. Never throws and never waits longer than the limit, even if the underlying call ignores it. */
async function source(fn, { table = '', optional = false } = {}) {
  const t0 = Date.now(); let timer;
  try {
    const value = await Promise.race([fn(), new Promise((_, reject) => { timer = setTimeout(() => reject(Object.assign(new Error('timed out'), { timeout: true })), SRC_MS + 1500); })]);
    return { ok: true, value, ms: Date.now() - t0 };
  } catch (e) {
    const why = e && e.timeout ? `timed out after ${Math.round(SRC_MS / 1000)} s` : missing(e) ? (optional ? 'not collected on this installation' : `the table siem.${table} does not exist yet (apply its migration)`) : denied(e) ? 'the API database account may not read it (apply the grants)' : `could not be read${/Code: (\d+)/.exec(String((e && e.message) || e)) ? ' (database error ' + /Code: (\d+)/.exec(String((e && e.message) || e))[1] + ')' : ''}`;
    if (!(e && e.timeout) && !missing(e)) console.error('exposure source failed:', String((e && e.message) || e).slice(0, 200));
    return { ok: false, value: null, ms: Date.now() - t0, error: why, not_collected: missing(e) && optional, timeout: !!(e && e.timeout) };
  } finally { clearTimeout(timer); }
}
const statusOf = (key, label, r, rows, last, extra = {}) => (r.ok ? { key, label, state: rows ? 'ok' : 'empty', count: rows, last: last || '', ms: r.ms, error: '', ...extra }
  : { key, label, state: r.not_collected ? 'not_collected' : 'failed', count: 0, last: '', ms: r.ms, error: r.error, ...extra });

// the current status is the newest status-changing action ('new' when none), the same rule as the incident list; it is not a column of siem.incidents
const statusOf2 = (a) => (a.ok ? ([...a.value].reverse().find((x) => x.new_status) || {}).new_status || 'new' : '');
module.exports = (app, h) => {
  app.get('/exposure/incident', ...h('read', async (req) => {
    const id = String(req.query.incident || ''); if (!INCIDENT.test(id)) return { __status: 400, error: 'incident id is not valid' };
    const [inc, hosts, actions] = await Promise.all([
      source(() => q('SELECT incident_id, title, severity, toString(first_ts) AS first_at, toString(last_ts) AS last_at, alert_count, merged_into FROM siem.incidents FINAL WHERE incident_id = {id:String} LIMIT 1', { id }), { table: 'incidents' }),
      source(() => q('SELECT asset_id, any(hostname) AS host_name, count() AS alerts, max(level) AS top_level, toString(min(ts)) AS first_at, toString(max(ts)) AS last_at FROM siem.incident_members FINAL WHERE incident_id = {id:String} AND asset_id != \'\' GROUP BY asset_id ORDER BY alerts DESC LIMIT 60', { id }), { table: 'incident_members' }),
      source(() => q('SELECT action_id, toString(ts) AS at, user, role, action, new_status, reason, note, data FROM siem.incident_actions WHERE incident_id = {id:String} ORDER BY ts', { id }), { table: 'incident_actions', optional: true }),
    ]);
    if (!inc.ok) return { __status: missing({ message: inc.error }) ? 503 : 502, error: inc.error.startsWith('the table') ? 'incidents are not set up yet: apply migration 009 (db/clickhouse/migrations/009_incidents.sql) and its grants' : `The incident ${inc.error}. Try again.` };
    if (!inc.value[0]) return { __status: 404, error: 'no such incident' };
    if (inc.value[0].merged_into) return { __status: 404, merged_into: inc.value[0].merged_into, error: 'this incident was merged into ' + inc.value[0].merged_into };
    const conclusion = actions.ok ? Mo.conclusionOf(actions.value.map((x) => ({ ...x, ts: x.at, data: safeJson(x.data) }))) : null; const i = inc.value[0];
    audit.log(req, 'exposure.incident', id, `${hosts.ok ? hosts.value.length : 0} affected host(s)`);
    return { incident: { incident_id: i.incident_id, title: M.clip(i.title, 200), severity: i.severity, status: statusOf2(actions), first: M.iso(i.first_at), last: M.iso(i.last_at), alert_count: Number(i.alert_count) },
      hosts: hosts.ok ? hosts.value.map((x) => ({ asset_id: x.asset_id, hostname: x.host_name || x.asset_id, alerts: Number(x.alerts), top_level: Number(x.top_level), first: M.iso(x.first_at), last: M.iso(x.last_at) })) : [], hosts_state: hosts.ok ? (hosts.value.length ? 'ok' : 'empty') : 'failed', hosts_error: hosts.ok ? '' : hosts.error,
      conclusion, conclusion_state: actions.ok ? 'ok' : 'failed', refreshed_at: new Date().toISOString() };
  }));

  app.get('/exposure/host', ...h('read', async (req) => {
    const asset = String(req.query.asset || ''); if (!ASSET.test(asset)) return { __status: 400, error: 'asset id must be 1-120 characters: letters, digits and . _ : -' };
    const incident = String(req.query.incident || ''); if (incident && !INCIDENT.test(incident)) return { __status: 400, error: 'incident id is not valid' };
    const range = RANGES[req.query.range] ? String(req.query.range) : '7d'; const hours = RANGES[range];
    const limit = Math.min(Math.max(parseInt(req.query.limit || String(DEFAULT_LIMIT), 10) || DEFAULT_LIMIT, 10), MAX_LIMIT); const offset = Math.max(parseInt(req.query.offset || '0', 10) || 0, 0);
    const p = { a: asset, h: hours };
    // every source in parallel, each bounded; the host record decides whether there is anything to analyse at all
    const [hostR, connR, lportR, listR, procR, evR, attrR, compR] = await Promise.all([
      source(() => q('SELECT asset_id, anyLast(hostname) AS host_name, anyLast(os_name) AS os_n, anyLast(os_version) AS os_v, anyLast(ips) AS host_ips, anyLast(agent_version) AS agent_v, anyLast(kind) AS host_kind, toString(max(last_seen)) AS seen_at, toString(max(last_heartbeat)) AS hb_at FROM siem.assets WHERE asset_id = {a:String} GROUP BY asset_id', p), { table: 'assets' }),
      source(() => q(`SELECT proto, local_ip, local_port, remote_ip, remote_port, any(process) AS proc, toString(min(ts)) AS first_at, toString(max(ts)) AS last_at, uniqExact(snapshot_id) AS snaps, count() AS n_rows FROM siem.connections
        WHERE asset_id = {a:String} AND ts > now() - INTERVAL {h:UInt32} HOUR AND state != 'LISTEN' AND remote_port > 0 GROUP BY proto, local_ip, local_port, remote_ip, remote_port ORDER BY last_at DESC LIMIT ${MAX_TUPLES}`, p), { table: 'connections' }),
      source(() => q("SELECT proto, local_port, any(process) AS proc FROM siem.connections WHERE asset_id = {a:String} AND ts > now() - INTERVAL {h:UInt32} HOUR AND state = 'LISTEN' AND remote_port = 0 GROUP BY proto, local_port LIMIT 3000", p), { table: 'connections' }),
      source(async () => { const rows = await ports.helpers.listeners({ asset: asset }); const approved = await ports.helpers.approvedPorts().catch(() => []); return { rows, approved }; }, { table: 'connections' }),
      source(() => q("SELECT user, count() AS procs, toString(min(ts)) AS first_at, toString(max(ts)) AS last_at FROM siem.processes WHERE asset_id = {a:String} AND snapshot_id = (SELECT argMax(snapshot_id, ts) FROM siem.processes WHERE asset_id = {a:String} AND ts > now() - INTERVAL 48 HOUR) AND user != '' GROUP BY user ORDER BY procs DESC LIMIT 60", p), { table: 'processes' }),
      source(() => q("SELECT action, direction, proto, src_ip, dst_ip, dst_port, any(name) AS pname, toString(min(ts)) AS first_at, toString(max(ts)) AS last_at, count() AS n FROM siem.network_events WHERE asset_id = {a:String} AND ts > now() - INTERVAL {h:UInt32} HOUR AND action IN ('connect', 'accept') GROUP BY action, direction, proto, src_ip, dst_ip, dst_port LIMIT 3000", p), { table: 'network_events', optional: true }),
      source(() => attrs.all(), { table: 'asset_attributes', optional: true }),
      incident ? source(async () => {
        const [m, a] = await Promise.all([q('SELECT count() AS n, toString(max(ts)) AS last_at, max(level) AS top FROM siem.incident_members FINAL WHERE incident_id = {i:String} AND asset_id = {a:String}', { i: incident, a: asset }),
          q('SELECT action_id, toString(ts) AS at, user, role, action, new_status, reason, note, data FROM siem.incident_actions WHERE incident_id = {i:String} ORDER BY ts', { i: incident }).catch(() => [])]);
        return { alerts: { n: Number((m[0] || {}).n || 0), last: M.iso((m[0] || {}).last_at), top: Number((m[0] || {}).top || 0) }, actions: a };
      }, { table: 'incident_members' }) : Promise.resolve(null),
    ]);
    if (!hostR.ok) return { __status: 502, error: `The host record ${hostR.error}. Nothing was analysed; try again.`, retryable: true };
    if (!hostR.value[0]) return { __status: 404, error: 'this host is not in the inventory' };
    const hr = hostR.value[0]; const host = { asset_id: hr.asset_id, hostname: hr.host_name || hr.asset_id, os: [hr.os_n, hr.os_v].filter(Boolean).join(' '), ips: (hr.host_ips || []).filter(Boolean).slice(0, 12), agent_version: hr.agent_v, kind: hr.host_kind, last_seen: M.iso(hr.seen_at), last_heartbeat: M.iso(hr.hb_at) };
    const attrMap = attrR.ok ? attrR.value.map : new Map();
    // ---- listeners (latest snapshot): consolidated, assessed by the port policy, owner process and account joined by pid
    let listeners = []; let listenersAt = ''; let snapshot = '';
    if (listR.ok) {
      const all = PI.consolidate(listR.value.rows); listenersAt = all.reduce((m, l) => (String(l.ts) > m ? String(l.ts) : m), ''); snapshot = (listR.value.rows[0] || {}).snapshot_id || '';
      listeners = all.map((l) => ({ ...l, exposure: ports.helpers.exposure(l.ip), ...ports.helpers.assess(l, listR.value.approved) }));
    }
    let pidUser = new Map();
    if (snapshot) { const u = await source(() => q('SELECT pid, any(user) AS puser FROM siem.processes WHERE asset_id = {a:String} AND snapshot_id = {s:String} GROUP BY pid LIMIT 5000', { a: asset, s: snapshot }), { table: 'processes' }); if (u.ok) pidUser = new Map(u.value.map((r) => [Number(r.pid), r.puser])); }
    for (const l of listeners) { const pid = (l.pids || [])[0]; if (pid && pidUser.has(Number(pid))) l.user = pidUser.get(Number(pid)); }
    // ---- accounts: from the latest process snapshot; the listeners each runs come from the same snapshot
    const accounts = procR.ok ? procR.value.map((r) => ({ user: r.user, procs: Number(r.procs), first: r.first_at, last: r.last_at, listens: listeners.filter((l) => l.user === r.user && l.exposure !== 'localhost').map((l) => `${l.port}/${String(l.proto).replace(/6$/, '')}`) })) : [];
    // ---- peers: which managed hosts own the remote addresses (an address listed for several hosts is not guessed)
    const conns = connR.ok ? connR.value.map((r) => ({ proto: r.proto, local_ip: r.local_ip, local_port: r.local_port, remote_ip: r.remote_ip, remote_port: r.remote_port, process: r.proc, state: '', first: r.first_at, last: r.last_at, snapshots: Number(r.snaps), rows: Number(r.n_rows) })) : [];
    const netEvents = evR.ok ? evR.value.map((r) => ({ action: r.action, direction: r.direction, proto: r.proto, src_ip: r.src_ip, dst_ip: r.dst_ip, dst_port: Number(r.dst_port), name: r.pname, first: r.first_at, last: r.last_at, n: Number(r.n) })) : [];
    const ipSet = new Set(); for (const c of conns) ipSet.add(c.remote_ip); for (const e of netEvents) { ipSet.add(e.src_ip); ipSet.add(e.dst_ip); }
    const ips = [...ipSet].filter((x) => x && /^[0-9a-f:.]+$/i.test(x)).slice(0, 300); const notes = [];
    const ownR = ips.length ? await source(() => q('SELECT asset_id, anyLast(hostname) AS host_name, anyLast(ips) AS host_ips FROM siem.assets GROUP BY asset_id HAVING hasAny(host_ips, {ips:Array(String)}) LIMIT 400', { ips }), { table: 'assets' }) : { ok: true, value: [], ms: 0 };
    const owners = new Map(); const seen = new Map();
    if (ownR.ok) for (const o of ownR.value) for (const ip of o.host_ips || []) if (ips.includes(ip) && o.asset_id !== asset) { (seen.get(ip) || seen.set(ip, []).get(ip)).push({ asset_id: o.asset_id, hostname: o.host_name }); }
    for (const [ip, list] of seen) { if (list.length === 1) owners.set(ip, list[0]); else notes.push(`The address ${ip} is listed for ${list.length} managed hosts, so no host is named for it (an address match is not an identity).`); }
    const peerIds = [...new Set([...owners.values()].map((o) => o.asset_id))].slice(0, 80);
    const vulnR = peerIds.length ? await source(() => { const { VULN_CTE } = require('./intel'); return q(`${VULN_CTE} SELECT asset_id, countIf(severity = 'critical') AS critical, countIf(severity = 'high') AS high, countIf(exploit_known = 1) AS exploited FROM f WHERE asset_id IN {ids:Array(String)} AND status != 'resolved' GROUP BY asset_id`, { ids: peerIds }); }, { table: 'vuln_detections', optional: true }) : { ok: true, value: [], ms: 0 };
    const peerVulns = new Map(vulnR.ok ? vulnR.value.map((r) => [r.asset_id, { critical: Number(r.critical), high: Number(r.high), exploited: Number(r.exploited) }]) : []);
    for (const id of peerIds) if (!attrMap.has(id) && attrR.ok) { /* no attributes set for this peer: criticality stays unknown, never assumed */ }
    const listenPorts = new Set((lportR.ok ? lportR.value : []).map((r) => `${String(r.proto).toLowerCase().replace(/6$/, '')}/${Number(r.local_port)}`)); for (const l of listeners) listenPorts.add(`${String(l.proto).toLowerCase().replace(/6$/, '')}/${l.port}`);
    // ---- compromise evidence (separate from the exposure)
    const compromise = compR && compR.ok ? X.compromiseOf({ alerts: compR.value.alerts, conclusion: Mo.conclusionOf(compR.value.actions.map((x) => ({ ...x, ts: x.at, data: safeJson(x.data) }))), incident }) : compR ? { state: 'unavailable', text: `The incident's alerts and conclusion could not be read (${compR.error}). Nothing is concluded about compromise.`, alerts: 0, conclusion: null, incident } : undefined;
    const now = Date.now();
    const sources = [
      statusOf('host', 'Host inventory', hostR, 1, host.last_seen), 
      statusOf('connections', 'Connection snapshots', connR, conns.length, conns.reduce((m, c) => (String(c.last) > m ? String(c.last) : m), ''), connR.ok && conns.length >= MAX_TUPLES ? { note: `Only the ${MAX_TUPLES} most recent distinct connections were read.`, state: 'partial' } : {}),
      statusOf('listeners', 'Listener snapshot', listR, listeners.length, listenersAt),
      statusOf('processes', 'Process inventory (accounts)', procR, accounts.length, accounts.reduce((m, a) => (String(a.last) > m ? String(a.last) : m), '')),
      statusOf('events', 'Endpoint connection events (auditd)', evR, netEvents.length, netEvents.reduce((m, e) => (String(e.last) > m ? String(e.last) : m), ''), evR.ok && !netEvents.length ? { note: 'No endpoint connect or accept event in the window: the auditd collector may be off, so direction comes from the listener table.' } : {}),
      statusOf('owners', 'Inventory address match (managed peers)', ownR, owners.size, ''), statusOf('findings', 'Peer vulnerability counts', vulnR, peerVulns.size, ''), statusOf('attributes', 'Asset criticality and environment', attrR, attrMap.size, ''),
      ...(compR ? [statusOf('incident', 'Incident alerts and analyst conclusion', compR, compR.ok ? compR.value.alerts.n : 0, compR.ok ? compR.value.alerts.last : '')] : []),
    ].map((s) => (['host', 'connections', 'listeners', 'processes', 'events'].includes(s.key) && s.state === 'ok' && s.last && X.freshness(s.last, now).state === 'old' ? { ...s, state: 'stale', note: (s.note ? s.note + ' ' : '') + `The newest record is ${X.freshness(s.last, now).text}.` } : s));
    const out = X.build({ host, attrs: attrMap, listeners, listenersAt, conns, listenPorts, netEvents, accounts, owners, peerVulns, compromise, sources, now, window: range, portInfo: (port, proto) => ports.KB.find((k) => k.port === Number(port) && (k.proto === 'both' || String(proto).startsWith(k.proto))) || null });
    out.notes.push(...notes);
    const items = out.items.slice(offset, offset + limit); const by = {}; for (const i of out.items) by[i.kind] = (by[i.kind] || 0) + 1;
    audit.log(req, 'exposure.host', asset.slice(0, 120), `${range}, ${out.total_items} item(s), ${sources.filter((s) => s.state === 'failed').length} source(s) failed`);
    return { ...out, items, offset, limit, hidden: Math.max(0, out.total_items - offset - items.length), by_kind: by, range, partial: sources.some((s) => ['failed', 'partial'].includes(s.state)) };
  }));
};
function safeJson(s) { try { return s ? JSON.parse(s) : {}; } catch { return {}; } }
module.exports._pure = { source, RANGES, MAX_TUPLES, MAX_LIMIT, DEFAULT_LIMIT };
