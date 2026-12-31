'use strict';
// Host inventory + per-host investigation endpoints. Detail tabs for alerts / file changes / events / vulnerabilities / ports
// reuse the existing list endpoints with ?asset=<id>; this file adds the host list, the per-host summary and the
// process / network / software views that had no endpoint.
const ch = require('../ch');
const { where, page, bandExpr, timeRange } = require('../filters');
const { VULN_CTE } = require('./intel');
const ports = require('./ports').helpers;
const attrs = require('../assetattrs');
const audit = require('../audit');
const fmt = require('../eventfmt');
const ov = require('../hostoverview');
const syslogs = require('./syslogs');
const hosttype = require('../hosttype');

const ASSET_BASE = `SELECT asset_id, anyLast(hostname) AS hostname, anyLast(kind) AS kind, anyLast(os_name) AS os_name, anyLast(os_version) AS os_version, anyLast(agent_id) AS agent_id,
  anyLast(agent_version) AS agent_version, anyLast(agent_runtime) AS agent_runtime, anyLast(collector) AS collector, anyLast(ips) AS ips, min(first_seen) AS first_seen,
  max(last_seen) AS last_seen, max(last_heartbeat) AS last_heartbeat, max(last_inventory) AS last_inventory, max(synthetic) AS synthetic FROM siem.assets`;
// online < 15 min since last event/heartbeat, stale < 24 h, otherwise offline (agent silent)
const statusOf = (lastSeen) => { const d = lastSeen ? (Date.now() - Date.parse(String(lastSeen).replace(' ', 'T') + 'Z')) / 60000 : Infinity; return d < 15 ? 'online' : d < 1440 ? 'stale' : 'offline'; };

module.exports = (app, h) => {
  const demo = (req) => (req.query.demo === 'hide' ? 'AND synthetic = 0' : req.query.demo === 'only' ? 'AND synthetic = 1' : '');
  const rng = (c) => `${c} >= {t_from:DateTime64(3)} AND ${c} <= {t_to:DateTime64(3)}`;

  app.get('/hosts', ...h('read', async (req) => {
    const t = timeRange(req); const p = t.params; const w = where(req, { q: ['hostname', 'asset_id'], synthetic: 'synthetic' });
    const [base, al, fm, vu, lst, at] = await Promise.all([
      ch.query(`${ASSET_BASE} WHERE ${w.sql} GROUP BY asset_id LIMIT 2000`, w.params),
      ch.query(`SELECT asset_id, count() AS alerts, countIf(level >= 13) AS critical, countIf(level >= 10 AND level < 13) AS high, max(level) AS max_level FROM siem.alerts WHERE ${rng('ts')} GROUP BY asset_id`, p),
      ch.query(`SELECT asset_id, count() AS n FROM siem.fim_events WHERE ${rng('ts')} AND is_baseline = 0 GROUP BY asset_id`, p),
      ch.query(`${VULN_CTE} SELECT asset_id, count() AS n, countIf(severity = 'critical') AS critical FROM f WHERE status != 'resolved' GROUP BY asset_id`),
      ports.listeners({ demo: req.query.demo }),
      attrs.all(),
    ]);
    const approved = await ports.approvedPorts(); const by = (rows) => Object.fromEntries(rows.map((r) => [r.asset_id, r]));
    const A = by(al), F = by(fm), V = by(vu); const P = {};
    lst.forEach((l) => { const a = ports.assess(l, approved); const x = (P[l.asset_id] ||= { listeners: 0, exposed: 0, risky: 0, review: 0 }); x.listeners++; if (ports.exposure(l.ip) !== 'localhost') x.exposed++; if (a.verdict === 'risky') x.risky++; if (a.verdict === 'review') x.review++; });
    let rows = base.map((a) => ({ ...a, ...hosttype.classify(a), ...attrs.shape(at.map.get(a.asset_id)), status: statusOf(a.last_seen), alerts: Number((A[a.asset_id] || {}).alerts || 0), critical: Number((A[a.asset_id] || {}).critical || 0), high: Number((A[a.asset_id] || {}).high || 0),
      max_level: Number((A[a.asset_id] || {}).max_level || 0), fim_changes: Number((F[a.asset_id] || {}).n || 0), vulns: Number((V[a.asset_id] || {}).n || 0), vulns_critical: Number((V[a.asset_id] || {}).critical || 0), ports: P[a.asset_id] || { listeners: 0, exposed: 0, risky: 0, review: 0 } }));
    const wantCrit = String(req.query.criticality || '');
    if (wantCrit === 'unset') rows = rows.filter((r) => !r.criticality); else if (attrs.CRITICALITY.includes(wantCrit)) rows = rows.filter((r) => r.criticality === wantCrit);
    const wantType = String(req.query.type || '');
    if (hosttype.TYPES.includes(wantType)) rows = rows.filter((r) => r.type === wantType);
    rows.sort((a, b) => b.critical - a.critical || b.max_level - a.max_level || b.alerts - a.alerts);
    const count = (f) => rows.filter(f).length;
    return { range: t, rows, attributes_available: at.available, kpis: { servers: count((r) => r.type === 'server'), endpoints: count((r) => r.type === 'endpoint'), critical_assets: count((r) => r.criticality === 'critical'), unclassified: count((r) => !r.criticality), hosts: rows.length, online: count((r) => r.status === 'online'), stale: count((r) => r.status === 'stale'), offline: count((r) => r.status === 'offline'), with_critical: count((r) => r.critical > 0), with_risky_ports: count((r) => r.ports.risky > 0), with_vulns: count((r) => r.vulns > 0) },
      os: Object.entries(rows.reduce((m, r) => { const k = `${r.os_name || r.kind || 'unknown'}`; m[k] = (m[k] || 0) + 1; return m; }, {})).map(([k, n]) => ({ k, n })).sort((a, b) => b.n - a.n),
      kinds: Object.entries(rows.reduce((m, r) => { m[r.kind || 'host'] = (m[r.kind || 'host'] || 0) + 1; return m; }, {})).map(([k, n]) => ({ k, n })) };
  }, { csv: { name: 'hosts', paged: false, columns: ['hostname', 'asset_id', 'type', 'endpoint', 'kind', 'os_name', 'os_version', 'status', 'criticality', 'environment', 'owner', 'tags', 'ips', 'agent_version', 'last_seen', 'last_heartbeat', 'alerts', 'critical', 'high', 'max_level', 'fim_changes', 'vulns', 'vulns_critical', 'synthetic'] } }));

  app.get('/hosts/:id/summary', ...h('read', async (req) => {
    const id = req.params.id; const t = timeRange(req); const p = { ...t.params, id }; const a = `asset_id = {id:String}`;
    const asset = await ch.query(`${ASSET_BASE} WHERE ${a} GROUP BY asset_id`, { id });
    if (!asset[0]) return { __status: 404, error: 'host not found' };
    const [alv, rules, tactics, k, fimv, fimk, vsev, procs, ctr, sw, net, ev] = await Promise.all([
      ch.query(`SELECT toStartOfInterval(ts, INTERVAL {b:UInt32} SECOND) AS t, ${bandExpr('level')} AS band, count() AS n FROM siem.alerts WHERE ${a} AND ${rng('ts')} GROUP BY t, band ORDER BY t`, { ...p, b: t.bucket }),
      ch.query(`SELECT rule_id AS k, any(description) AS label, max(level) AS level, count() AS n FROM siem.alerts WHERE ${a} AND ${rng('ts')} GROUP BY k ORDER BY n DESC LIMIT 8`, p),
      ch.query(`SELECT arrayJoin(mitre_tactics) AS k, count() AS n FROM siem.alerts WHERE ${a} AND ${rng('ts')} GROUP BY k ORDER BY n DESC LIMIT 10`, p),
      ch.query(`SELECT count() AS alerts, countIf(level >= 13) AS critical, countIf(level >= 10 AND level < 13) AS high, uniqExact(user) AS users, uniqExactIf(src_ip, src_ip != '') AS src_ips,
        (SELECT count() FROM siem.events WHERE ${a} AND ${rng('ts')}) AS events FROM siem.alerts WHERE ${a} AND ${rng('ts')}`, p),
      ch.query(`SELECT toStartOfInterval(ts, INTERVAL {b:UInt32} SECOND) AS t, change_type AS band, count() AS n FROM siem.fim_events WHERE ${a} AND ${rng('ts')} AND is_baseline = 0 GROUP BY t, band ORDER BY t`, { ...p, b: t.bucket }),
      ch.query(`SELECT count() AS files, countIf(deleted = 1) AS deleted FROM (SELECT path, argMax(deleted, last_ts) AS deleted FROM siem.fim_state WHERE ${a} GROUP BY path)`, { id }),
      ch.query(`${VULN_CTE} SELECT severity AS k, count() AS n, countIf(exploit_known = 1) AS exploited FROM f WHERE ${a} AND status != 'resolved' GROUP BY k`, { id }),
      ch.query(`SELECT count() AS n, any(ts) AS ts FROM siem.processes WHERE ${a} AND snapshot_id = (SELECT argMax(snapshot_id, ts) FROM siem.processes WHERE ${a})`, { id }),
      ch.query(`SELECT count() AS n, countIf(privileged = 1) AS privileged FROM siem.containers FINAL WHERE ${a}`, { id }),
      ch.query(`SELECT count() AS n FROM siem.software_inventory WHERE ${a} AND snapshot_id = (SELECT argMax(snapshot_id, ts) FROM siem.software_inventory WHERE ${a})`, { id }),
      ch.query(`SELECT countIf(state != 'LISTEN') AS conns, uniqExactIf(remote_ip, remote_ip != '') AS remotes FROM siem.connections WHERE ${a} AND snapshot_id = (SELECT argMax(snapshot_id, ts) FROM siem.connections WHERE ${a} AND ts > now() - INTERVAL 24 HOUR)`, { id }),
      ch.query(`SELECT family AS k, count() AS n FROM siem.events WHERE ${a} AND ${rng('ts')} GROUP BY k ORDER BY n DESC LIMIT 10`, p),
    ]);
    const lst = await ports.listeners({ asset: id }); const approved = await ports.approvedPorts();
    const pv = {}; let exposed = 0; lst.forEach((l) => { const v = ports.assess(l, approved).verdict; pv[v] = (pv[v] || 0) + 1; if (ports.exposure(l.ip) !== 'localhost') exposed++; });
    const at = await attrs.all();
    return { asset: { ...asset[0], status: statusOf(asset[0].last_seen) }, attributes: attrs.shape(at.map.get(id)), attributes_available: at.available, range: t, kpis: k[0], alertVolume: alv, rules, tactics, fimVolume: fimv, fim: fimk[0], vulnBySeverity: vsev,
      processes: Number(procs[0].n), processes_ts: procs[0].ts, containers: ctr[0], software: Number(sw[0].n), network: net[0], families: ev,
      ports: { total: lst.length, exposed, verdicts: Object.entries(pv).map(([k2, n]) => ({ k: k2, n })) } };
  }));

  // Everything about one host on one page. Each part is read separately: a part that fails is reported as unavailable and never shown as empty.
  app.get('/hosts/:id/overview', ...h('read', async (req) => {
    const id = String(req.params.id).slice(0, 200); const t = timeRange(req); const p = { ...t.params, id };
    const found = await ch.query(`${ASSET_BASE} WHERE asset_id = {id:String} GROUP BY asset_id`, { id });
    if (!found[0]) return { __status: 404, error: 'host not found' };
    const asset = found[0]; const failed = [];
    const part = async (label, fn) => { try { return await fn(); } catch (e) { console.error('host overview:', label, String(e.message).slice(0, 200)); if (label) failed.push(label); return null; } };
    const since = `ts >= now() - INTERVAL ${ov.WINDOW_DAYS} DAY`;
    const one = async (sql) => (await ch.query(sql, { id }))[0] || { n: 0, newest: null };
    const snapshot = (table, hint) => one(`SELECT count() AS n, max(ts) AS newest FROM siem.${table} WHERE asset_id = {id:String} AND snapshot_id = (SELECT argMax(snapshot_id, ts) FROM siem.${table} WHERE asset_id = {id:String})`).then((r) => ({ ...r, note: hint }));

    let reportState = 'ok';
    const [reportRows, families, fim, software, processes, connections, coverage, attributes, alerts, events, changes, rejected] = await Promise.all([
      ch.query('SELECT * FROM siem.agent_status WHERE asset_id = {id:String} ORDER BY reported_ts DESC LIMIT 1', { id }).then((r) => { if (!r.length) reportState = 'none'; return r; },
        (e) => { reportState = /Code: (60|81|497)\b|UNKNOWN_TABLE|ACCESS_DENIED/.test(String(e.message)) ? 'not_installed' : 'error'; return []; }),
      part('Stored record types', () => ch.query(`SELECT family AS k, count() AS n, max(ts) AS newest FROM siem.events WHERE asset_id = {id:String} AND ${since} GROUP BY k ORDER BY k`, { id })),
      part('', () => one(`SELECT count() AS n, max(ts) AS newest, countIf(is_baseline = 1) AS baseline FROM siem.fim_events WHERE asset_id = {id:String} AND ${since}`)),
      part('', () => snapshot('software_inventory', 'packages in the latest snapshot')),
      part('', () => snapshot('processes', 'processes in the latest snapshot')),
      part('', () => snapshot('connections', 'sockets in the latest snapshot that had any')),
      part('', () => syslogs.coverage({ query: { asset: id } })),
      part('Console-set attributes', () => attrs.all()),
      part('Recent alerts', () => ch.query(`SELECT alert_id, ts, level, rule_id, description, source FROM siem.alerts WHERE asset_id = {id:String} AND ${rng('ts')} ORDER BY ts DESC LIMIT 10`, p)),
      part('Recent events', async () => fmt.readablePage(ch, await ch.query(`SELECT event_id, ts, family, severity, rule_description, message, ${fmt.pageKeys('events')} FROM siem.events WHERE asset_id = {id:String} AND ${rng('ts')} ORDER BY ts DESC LIMIT 10`, p), { index: 'events', table: 'siem.events', idColumn: 'event_id', rowId: 'event_id' })),
      part('Recent file changes', () => ch.query(`SELECT event_id, ts, path, change_type, severity FROM siem.fim_events WHERE asset_id = {id:String} AND ${rng('ts')} AND is_baseline = 0 ORDER BY ts DESC LIMIT 10`, p)),
      part('', async () => {
        if (!asset.agent_id) return { n: 0, reasons: [], newest: null };
        const rows = await ch.query('SELECT reason, count() AS n, max(received_at) AS latest FROM siem.dead_letters WHERE agent_id = {a:String} AND received_at >= now() - INTERVAL 24 HOUR GROUP BY reason ORDER BY n DESC LIMIT 50', { a: asset.agent_id });
        return { n: rows.reduce((s, r) => s + Number(r.n), 0), reasons: rows.slice(0, 5).map((r) => ({ reason: String(r.reason).slice(0, 300), n: Number(r.n) })), newest: rows.map((r) => r.latest).sort().pop() || null };
      }),
    ]);

    const report = ov.shapeAgentReport(reportRows[0]);
    const mine = coverage && coverage.hosts.find((x) => x.asset_id === id);
    const sources = coverage ? (mine ? mine.sources : []) : null;
    // "Logs": the stored log events, or failing that the newest record any system-log source reports
    const logFamily = families && families.find((f) => f.k === 'log');
    const types = ov.dataTypes(report, {
      logs: families ? { n: logFamily ? logFamily.n : 0, newest: logFamily ? logFamily.newest : null, note: `log events stored in the last ${ov.WINDOW_DAYS} days` } : undefined,
      fim: fim ? { ...fim, note: `file records in the last ${ov.WINDOW_DAYS} days (${Number(fim.baseline || 0)} baseline)` } : undefined,
      software: software || undefined, processes: processes || undefined, connections: connections || undefined,
    }, families);
    const shaped = attributes ? attrs.shape(attributes.map.get(id)) : null;
    return {
      generated: new Date().toISOString(), range: t, window_days: ov.WINDOW_DAYS, stale_min: ov.STALE_MIN,
      identity: { ...asset, last_heartbeat: ov.epochMs(asset.last_heartbeat) === null ? null : asset.last_heartbeat, last_inventory: ov.epochMs(asset.last_inventory) === null ? null : asset.last_inventory, status: statusOf(asset.last_seen),
        attributes: shaped, attributes_available: Boolean(attributes && attributes.available) },
      agent: { report, report_state: reportState, heartbeat_age_min: ov.ageMin(asset.last_heartbeat, Date.now()) },
      data_types: types, sources, source_status_text: coverage ? coverage.status_text : {},
      activity: { alerts, events, changes },
      issues: ov.issues({ report, reportState, lastHeartbeat: asset.last_heartbeat, sources, statusText: coverage ? coverage.status_text : {}, rejected, types, failed }),
    };
  }));

  // Criticality, environment, owner and tags of a host. Administrators only (they change how incidents are ordered); audited with before and after.
  app.post('/hosts/:id/attributes', ...h('admin', async (req) => {
    const id = String(req.params.id).slice(0, 200);
    const v = attrs.validate(req.body); if (v.error) return { __status: 400, error: v.error };
    const known = await ch.query('SELECT asset_id FROM siem.assets WHERE asset_id = {id:String} LIMIT 1', { id });
    if (!known[0]) return { __status: 404, error: 'host not found' };
    let r;
    try { r = await attrs.save(id, v.value, req.user.name); } catch (e) { if (attrs.missing(e) || /asset_attributes/i.test(String(e.message))) return { __status: 503, error: attrs.MSG }; throw e; }
    audit.log(req, 'asset.attributes', id, `${r.before} -> ${r.after}`);
    return { ok: true, attributes: attrs.shape({ asset_id: id, ...v.value, ...(await attrs.all()).map.get(id) }) };
  }));

  const latest = (table) => `snapshot_id = (SELECT argMax(snapshot_id, ts) FROM siem.${table} WHERE asset_id = {id:String})`;
  app.get('/hosts/:id/processes', ...h('read', async (req) => {
    const p = page(req, ['pid', 'name', 'user', 'ppid'], 'pid', 'ASC'); const params = { id: req.params.id, lim: p.limit, off: p.offset }; let q = '';
    if (req.query.q) { params.q = String(req.query.q).slice(0, 100); q = 'AND (positionCaseInsensitive(name, {q:String}) > 0 OR positionCaseInsensitive(exe, {q:String}) > 0 OR positionCaseInsensitive(user, {q:String}) > 0)'; }
    const [rows, tot, users] = await Promise.all([
      ch.query(`SELECT pid, ppid, name, exe, user, cmdline, ts FROM siem.processes WHERE asset_id = {id:String} AND ${latest('processes')} ${q} ORDER BY ${p.order} LIMIT {lim:UInt32} OFFSET {off:UInt32}`, params),
      ch.query(`SELECT count() AS n FROM siem.processes WHERE asset_id = {id:String} AND ${latest('processes')} ${q}`, params),
      ch.query(`SELECT user AS k, count() AS n FROM siem.processes WHERE asset_id = {id:String} AND ${latest('processes')} GROUP BY k ORDER BY n DESC LIMIT 8`, params)]);
    return { rows, total: Number(tot[0].n), limit: p.limit, offset: p.offset, users };
  }));
  app.get('/hosts/:id/network', ...h('read', async (req) => {
    const params = { id: req.params.id };
    const rows = await ch.query(`SELECT proto, local_ip, local_port, remote_ip, remote_port, state, pid, process, ts,
        remote_ip != '' AND remote_ip IN (SELECT ioc_value FROM siem.ioc_matches WHERE asset_id = {id:String}) AS ioc
      FROM siem.connections WHERE asset_id = {id:String} AND ${latest('connections')} AND state != 'LISTEN' ORDER BY ioc DESC, remote_ip, local_port LIMIT 1000`, params);
    return { rows, states: Object.entries(rows.reduce((m, r) => { m[r.state] = (m[r.state] || 0) + 1; return m; }, {})).map(([k, n]) => ({ k, n })) };
  }));
  app.get('/hosts/:id/software', ...h('read', async (req) => {
    const p = page(req, ['name', 'version'], 'name', 'ASC'); const params = { id: req.params.id, lim: p.limit, off: p.offset }; let q = '';
    if (req.query.q) { params.q = String(req.query.q).slice(0, 100); q = 'AND positionCaseInsensitive(name, {q:String}) > 0'; }
    const [rows, tot] = await Promise.all([
      ch.query(`SELECT name, version, arch, vendor, ts FROM siem.software_inventory WHERE asset_id = {id:String} AND ${latest('software_inventory')} ${q} ORDER BY ${p.order} LIMIT {lim:UInt32} OFFSET {off:UInt32}`, params),
      ch.query(`SELECT count() AS n FROM siem.software_inventory WHERE asset_id = {id:String} AND ${latest('software_inventory')} ${q}`, params)]);
    return { rows, total: Number(tot[0].n), limit: p.limit, offset: p.offset };
  }));
};
