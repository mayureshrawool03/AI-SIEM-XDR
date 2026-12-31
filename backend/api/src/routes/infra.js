'use strict';
const fmt = require('../eventfmt');
const ch = require('../ch');
const { where, page } = require('../filters');
const intel = require('./intel');
const { VULN_CTE } = intel;

module.exports = (app, h) => {
  const RISK_LATEST = `SELECT risk_id, any(scope) AS scope, any(check_id) AS check_id, any(title) AS title, any(severity) AS severity, any(cluster) AS cluster, any(namespace) AS namespace,
    any(resource_kind) AS resource_kind, any(resource_name) AS resource_name, any(asset_id) AS asset_id, argMax(evidence, ts) AS evidence, any(remediation) AS remediation,
    any(reference) AS reference, min(ts) AS first_seen, max(ts) AS last_seen, max(synthetic) AS synthetic FROM (SELECT * FROM siem.config_risks WHERE scope = {scope:String})`;

  // =============================================================== containers
  app.get('/dashboards/containers', ...h('read', async (req) => {
    const w = where(req, { ts: 'ts', asset: 'asset_id', synthetic: 'synthetic' });
    const wa = where(req, { ts: 'ts', asset: 'asset_id', synthetic: 'synthetic' });
    const [k, sev, reg] = await Promise.all([
      ch.query(`SELECT (SELECT countIf(state = 'running') FROM siem.containers FINAL) AS running, (SELECT count() FROM siem.containers FINAL) AS containers,
        (SELECT count() FROM siem.container_images FINAL) AS images, (SELECT countIf(privileged = 1) FROM siem.containers FINAL) AS privileged,
        (SELECT uniqExactIf(resource_name, severity = 'critical') FROM siem.config_risks WHERE scope = 'container') AS critical_risk_containers,
        (SELECT count() FROM siem.alerts WHERE ${w.sql} AND has(groups, 'container')) AS runtime_alerts`, w.params),
      ch.query("SELECT severity AS k, uniqExact(risk_id) AS n FROM siem.config_risks WHERE scope = 'container' GROUP BY k"),
      ch.query('SELECT registry AS k, count() AS n FROM siem.container_images FINAL GROUP BY k ORDER BY n DESC LIMIT 10'),
    ]);
    return { kpis: k[0], riskSeverity: sev, registries: reg };
  }));
  app.get('/containers/inventory', ...h('read', async (req) => {
    const w = where(req, { asset: 'asset_id', q: ['name', 'image'], synthetic: 'synthetic' });
    return { rows: await ch.query(`SELECT asset_id, container_id, name, image, state, privileged, user, run_as_root, host_network, host_pid, read_only, cap_add, mounts, ts, synthetic
      FROM siem.containers FINAL WHERE ${w.sql} ORDER BY privileged DESC, name LIMIT 500`, w.params) };
  }));
  app.get('/containers/images', ...h('read', async (req) => {
    const w = where(req, { asset: 'asset_id', q: ['image', 'registry'], synthetic: 'synthetic' });
    const c = [w.sql]; if (req.query.registry) { w.params.f_reg = String(req.query.registry).slice(0, 200); c.push('registry = {f_reg:String}'); }
    const rows = await ch.query(`${VULN_CTE}, iv AS (SELECT asset_id, image, countIf(severity = 'critical') AS critical, countIf(severity = 'high') AS high, countIf(severity IN ('medium','low')) AS other
      FROM f WHERE scope = 'image' AND status != 'resolved' GROUP BY asset_id, image)
      SELECT i.asset_id AS asset_id, i.image AS image, i.registry AS registry, i.repository AS repository, i.tag AS tag, i.digest AS digest, i.size AS size, i.pkg_count AS pkg_count,
      i.used_by AS used_by, i.ts AS ts, i.synthetic AS synthetic, iv.critical AS critical, iv.high AS high, iv.other AS other, (i.tag = 'latest' OR i.tag = '') AS mutable_tag
      FROM siem.container_images AS i FINAL LEFT JOIN iv ON i.asset_id = iv.asset_id AND i.image = iv.image WHERE ${c.join(' AND ').replace(/\b(asset_id|image|registry|synthetic)\b/g, 'i.$1')}
      ORDER BY critical DESC, high DESC, image LIMIT 300`, w.params);
    return { rows };
  }));
  app.get('/containers/risks', ...h('read', async (req) => {
    const c = []; const params = { scope: 'container' };
    if (req.query.severity) { params.sev = String(req.query.severity).split(',').slice(0, 4); c.push('severity IN {sev:Array(String)}'); }
    if (req.query.check) { params.chk = String(req.query.check).slice(0, 20); c.push('check_id = {chk:String}'); }
    if (req.query.name) { params.nm = String(req.query.name).slice(0, 200); c.push('resource_name = {nm:String}'); }
    return { rows: await ch.query(`SELECT * FROM (${RISK_LATEST} GROUP BY risk_id) ${c.length ? 'WHERE ' + c.join(' AND ') : ''}
      ORDER BY multiIf(severity = 'critical', 0, severity = 'high', 1, severity = 'medium', 2, 3), resource_name LIMIT 500`, params) };
  }));
  app.get('/containers/runtime', ...h('read', async (req) => {
    const w = where(req, { ts: 'ts', asset: 'asset_id', q: ['message', 'process'], synthetic: 'synthetic' }); const p = page(req, ['ts', 'severity'], 'ts');
    const rows = await ch.query(`SELECT event_id, ts, asset_id, hostname, severity, rule_id, rule_description, process, message, data, synthetic, ${fmt.helperSelect('events')} FROM siem.events
      WHERE ${w.sql} AND family = 'container.runtime' ORDER BY ${p.order} LIMIT {lim:UInt32} OFFSET {off:UInt32}`, { ...w.params, lim: p.limit, off: p.offset });
    return { rows: fmt.attachReadable(rows), limit: p.limit, offset: p.offset, as_of: w.time.to };
  }));

  // Kubernetes routes live in routes/k8s.js

  // =============================================================== assets
  app.get('/assets', ...h('read', async (req) => {
    const w = where(req, { q: ['hostname', 'asset_id'], synthetic: 'synthetic' });
    const t = where(req, { ts: 'ts' });
    const rows = await ch.query(`SELECT a.asset_id AS asset_id, a.hostname AS hostname, a.kind AS kind, a.os_name AS os_name, a.os_version AS os_version, a.agent_version AS agent_version,
      a.agent_runtime AS agent_runtime, a.collector AS collector, a.ips AS ips, a.first_seen AS first_seen, a.last_seen AS last_seen, a.last_heartbeat AS last_heartbeat,
      a.last_inventory AS last_inventory, a.synthetic AS synthetic, coalesce(al.n, 0) AS alerts, coalesce(al.mx, 0) AS max_level
      FROM (SELECT asset_id, anyLast(hostname) AS hostname, anyLast(kind) AS kind, anyLast(os_name) AS os_name, anyLast(os_version) AS os_version, anyLast(agent_version) AS agent_version,
        anyLast(agent_runtime) AS agent_runtime, anyLast(collector) AS collector, anyLast(ips) AS ips, min(first_seen) AS first_seen, max(last_seen) AS last_seen,
        max(last_heartbeat) AS last_heartbeat, max(last_inventory) AS last_inventory, max(synthetic) AS synthetic FROM siem.assets GROUP BY asset_id) AS a
      LEFT JOIN (SELECT asset_id, count() AS n, max(level) AS mx FROM siem.alerts WHERE ${t.sql} GROUP BY asset_id) AS al ON a.asset_id = al.asset_id
      WHERE ${w.sql.replace(/\b(hostname|asset_id|synthetic)\b/g, 'a.$1')} ORDER BY max_level DESC, last_seen DESC LIMIT 500`, { ...w.params, ...t.params });
    return { rows };
  }));
  app.get('/assets/:id', ...h('read', async (req) => {
    const id = req.params.id;
    const [a, alerts, sw, vul, fim, ctr] = await Promise.all([
      ch.query(`SELECT asset_id, anyLast(hostname) AS hostname, anyLast(kind) AS kind, anyLast(os_name) AS os_name, anyLast(os_version) AS os_version, anyLast(agent_id) AS agent_id,
        anyLast(agent_version) AS agent_version, anyLast(agent_runtime) AS agent_runtime, anyLast(collector) AS collector, anyLast(ips) AS ips, min(first_seen) AS first_seen,
        max(last_seen) AS last_seen, max(last_heartbeat) AS last_heartbeat, max(last_inventory) AS last_inventory, max(synthetic) AS synthetic FROM siem.assets WHERE asset_id = {id:String} GROUP BY asset_id`, { id }),
      ch.query('SELECT alert_id, ts, rule_id, level, description FROM siem.alerts WHERE asset_id = {id:String} ORDER BY ts DESC LIMIT 20', { id }),
      ch.query(`SELECT name, version, arch FROM siem.software_inventory WHERE asset_id = {id:String} AND snapshot_id = (SELECT argMax(snapshot_id, ts) FROM siem.software_inventory WHERE asset_id = {id:String}) ORDER BY name LIMIT 500`, { id }),
      ch.query(`${VULN_CTE} SELECT finding_id, cve_id, severity, cvss, package, installed, fixed_version, status FROM f WHERE asset_id = {id:String} AND status != 'resolved' ORDER BY cvss DESC LIMIT 50`, { id }),
      ch.query("SELECT count() AS files, countIf(deleted = 1) AS deleted FROM (SELECT path, argMax(deleted, last_ts) AS deleted FROM siem.fim_state WHERE asset_id = {id:String} GROUP BY path)", { id }),
      ch.query('SELECT name, image, state, privileged FROM siem.containers FINAL WHERE asset_id = {id:String} LIMIT 100', { id })]);
    if (!a[0]) return { __status: 404, error: 'asset not found' };
    return { asset: a[0], alerts, software: sw, vulns: vul, fim: fim[0], containers: ctr };
  }));
  app.get('/meta/assets', ...h('read', async () => ({ rows: await ch.query("SELECT asset_id, anyLast(hostname) AS hostname FROM siem.assets WHERE asset_id != '' GROUP BY asset_id ORDER BY hostname LIMIT 1000") })));
};
