'use strict';
// Kubernetes Security API (docs/kubernetes.md). Read-only: nothing here talks to a cluster, and nothing writes. Every filter is validated and bound (no SQL from the UI),
// paging is bounded, and every answer says what it was built from and what the collector does NOT provide, so an empty table is never read as "all clear".
const ch = require('../ch');
const { where } = require('../filters');
const catalog = require('../k8s_catalog.json');

const envInt = (k, d, lo, hi) => { const v = parseInt(process.env[k] || '', 10); return Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : d; };
const STALE_MIN = envInt('K8S_STALE_MIN', 30, 5, 1440);              // the collector runs every 10 min by default; three missed runs = stale
const RBAC_WINDOW_H = envInt('K8S_RBAC_WINDOW_H', 24, 2, 168);
const RETENTION_DAYS = envInt('RETENTION_DAYS', 0, 0, 3650);       // 0 = not known to the API
const MAX_OFFSET = 10000; const RBAC_FETCH = 2000;

const WL_KINDS = ['Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'Job', 'CronJob', 'ReplicaSet'];
const WL = '(' + WL_KINDS.map((k) => `'${k}'`).join(',') + ')';
const SEV = ['critical', 'high', 'medium', 'low'];
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, none: 9 };
const FLAGS = { privileged: ['privileged = 1', 'privileged', 'critical'], host_network: ['host_network = 1', 'hostNetwork', 'high'], host_pid: ['host_pid = 1', 'hostPID', 'high'],
  host_path: ['host_path = 1', 'hostPath', 'high'], run_as_root: ['run_as_root = 1', 'may run as root', 'medium'], no_limits: ['has_limits = 0', 'no limits', 'low'] };
const NAME_RX = /^[A-Za-z0-9._:\/-]{1,253}$/;
const bad = (m) => ({ __status: 400, error: m });

// ------------------------------------------------------------------ pure helpers (tested without a database)
const utcMs = (s) => { if (!s) return null; const t = Date.parse(String(s).replace(' ', 'T') + (/[zZ]$/.test(String(s)) ? '' : 'Z')); return Number.isNaN(t) ? null : t; };

// "registry:5000/team/app:1.2@sha256:…" -> parts. A reference with no registry names the runtime's default registry, which this page cannot know, so it is left empty rather than guessed.
function parseImage(ref) {
  const raw = String(ref || '').slice(0, 300); let rest = raw; let digest = '';
  const at = rest.indexOf('@'); if (at >= 0) { digest = rest.slice(at + 1); rest = rest.slice(0, at); }
  const segs = rest.split('/'); let registry = '';
  if (segs.length > 1 && (segs[0].includes('.') || segs[0].includes(':') || segs[0] === 'localhost')) registry = segs.shift();
  let last = segs.length ? segs[segs.length - 1] : ''; let tag = '';
  const c = last.lastIndexOf(':'); if (c >= 0) { tag = last.slice(c + 1); last = last.slice(0, c); segs[segs.length - 1] = last; }
  return { ref: raw, registry, repository: segs.join('/'), tag, digest, pinned: !!digest, mutable: !digest && (!tag || tag === 'latest') };
}
function freshness(lastTs, nowMs, staleMin = STALE_MIN) {
  const t = utcMs(lastTs); if (t === null) return { state: 'never', age_s: null };
  const age = Math.max(0, Math.round((nowMs - t) / 1000));
  return { state: age > staleMin * 60 ? 'stale' : 'fresh', age_s: age };
}
const flagsOf = (r) => Object.entries(FLAGS).filter(([, [cond]]) => { const [, col, val] = cond.match(/^(\w+) = (\d)$/); return Number(r[col]) === Number(val); }).map(([id, [, label, severity]]) => ({ id, label, severity }));
function outcomeOf(code) { const c = Number(code) || 0; if (!c) return 'unknown'; if (c < 400) return 'success'; if (c === 401 || c === 403) return 'denied'; return 'failed'; }
const OUTCOME_SQL = { success: 'code > 0 AND code < 400', denied: 'code IN (401, 403)', failed: 'code >= 400 AND code NOT IN (401, 403)', unknown: 'code = 0' };
function explain(checkId) { const c = catalog.checks[checkId]; return c ? { why: c.why, inspect: c.inspect, recommendation: c.recommendation, recommendation_only: true } : { why: '', inspect: [], recommendation: '', recommendation_only: true, uncatalogued: true }; }
const parseJson = (s) => { try { const o = JSON.parse(s); return o && typeof o === 'object' && !Array.isArray(o) ? o : null; } catch { return null; } };

// What a binding's OBSERVED rules and subjects imply. These are inferences from collected facts, labelled as such in the UI; they are not detections of misuse.
const READ = ['get', 'list', 'watch', '*'];
function rbacFacts(b) {
  const out = []; const add = (id, severity, label, why) => { if (!out.some((x) => x.id === id)) out.push({ id, severity, label, why }); };
  const cluster = b.kind === 'ClusterRoleBinding'; const subjects = Array.isArray(b.subjects) ? b.subjects : []; const rules = Array.isArray(b.rules) ? b.rules : [];
  if (b.role_ref === 'cluster-admin') add('cluster_admin', 'high', 'cluster-admin', 'The bound subjects hold every permission on every resource' + (cluster ? ' in the cluster.' : ' in this namespace.'));
  for (const s of subjects) {
    if (s && (s.name === 'system:anonymous' || s.name === 'system:unauthenticated')) add('anonymous', 'critical', 'anonymous subject', 'Requests without credentials are matched by this binding.');
    if (s && s.kind === 'Group' && s.name === 'system:authenticated') add('broad_group', 'medium', 'all authenticated users', 'Every authenticated identity, including every service account, is granted this role.');
  }
  for (const r of rules) {
    const verbs = (r && r.verbs) || []; const res = (r && r.resources) || [];
    if (verbs.includes('*') && res.includes('*')) { add('wildcard_all', 'high', 'wildcard verbs and resources', 'Equivalent to full control of everything this role covers, including resource types added later (this covers secrets and exec, which are therefore not listed separately).'); continue; }
    if (verbs.includes('*')) add('wildcard_verbs', 'medium', 'wildcard verbs', 'Every action is allowed on the listed resources.');
    if ((res.includes('secrets') || res.includes('*')) && verbs.some((v) => READ.includes(v))) add('secrets_read', cluster ? 'medium' : 'low', 'can read secrets', cluster ? 'Secrets in every namespace can be read.' : 'Secrets in this namespace can be read.');
    if (res.some((x) => x === 'pods/exec' || x === 'pods/attach' || x === '*') && (verbs.includes('create') || verbs.includes('*'))) add('exec', 'medium', 'can exec into pods', 'Commands can be run inside running pods.');
    if (verbs.some((v) => ['escalate', 'bind', 'impersonate'].includes(v))) add('escalation', 'high', 'can escalate privileges', 'The verbs escalate, bind or impersonate allow gaining permissions the subject does not currently hold.');
  }
  return out;
}
const worstSev = (list) => list.reduce((m, x) => Math.min(m, SEV_RANK[x.severity] ?? 9), 9);

function paging(req, sorts, def, defDir = 'DESC', tie = '') {
  const limit = [25, 50, 100, 200].includes(Number(req.query.limit)) ? Number(req.query.limit) : 50;
  const offset = Math.min(Math.max(parseInt(req.query.offset || '0', 10) || 0, 0), MAX_OFFSET);
  const key = Object.prototype.hasOwnProperty.call(sorts, req.query.sort) ? req.query.sort : def;
  const o = String(req.query.order || '').toLowerCase(); const dir = o === 'asc' ? 'ASC' : o === 'desc' ? 'DESC' : defDir;
  return { limit, offset, sort: key, dir: dir.toLowerCase(), order: `${sorts[key].replace(/\{d\}/g, dir)}${tie ? ', ' + tie : ''}` };
}
const ident = (v, n = 100) => (typeof v === 'string' && v.length <= n && /^[A-Za-z0-9._:\/@ -]+$/.test(v) ? v : '');
const csv = (v, allowed) => String(v || '').split(',').map((x) => x.trim()).filter((x) => allowed.includes(x));

module.exports = (app, h) => {
  const RISK_LATEST = `SELECT risk_id, any(scope) AS scope, any(check_id) AS check_id, any(title) AS title, any(severity) AS severity, any(cluster) AS cluster, any(namespace) AS namespace,
    any(resource_kind) AS resource_kind, any(resource_name) AS resource_name, any(asset_id) AS asset_id, argMax(evidence, ts) AS evidence, any(remediation) AS remediation,
    any(reference) AS reference, min(ts) AS first_seen, max(ts) AS last_seen, max(synthetic) AS synthetic FROM (SELECT * FROM siem.config_risks WHERE scope = {scope:String})`;
  const clusterLast = async () => { const rows = await ch.query('SELECT cluster, max(ts) AS last_refresh FROM siem.k8s_resources GROUP BY cluster'); return Object.fromEntries(rows.map((r) => [r.cluster, r.last_refresh])); };
  const demo = (req) => where(req, { synthetic: 'synthetic' });

  // ============================================================ cluster overview
  app.get('/dashboards/kubernetes', ...h('read', async (req) => {
    const w = where(req, { ts: 'ts', synthetic: 'synthetic' }); const cl = req.query.cluster ? 'AND cluster = {cl:String}' : ''; const ecl = req.query.cluster ? 'AND location = {cl:String}' : '';
    const params = { ...w.params, cl: String(req.query.cluster || '').slice(0, 100) };
    const [k, sev, ns, kinds, inv, aud, assets] = await Promise.all([
      ch.query(`SELECT (SELECT uniqExact(cluster) FROM siem.k8s_resources FINAL) AS clusters, (SELECT uniqExact((cluster, namespace)) FROM siem.k8s_resources FINAL WHERE namespace != '' ${cl}) AS namespaces,
        (SELECT count() FROM siem.k8s_resources FINAL WHERE kind IN ${WL} ${cl}) AS workloads,
        (SELECT uniqExactIf((cluster, namespace, resource_kind, resource_name), severity IN ('critical', 'high') AND scope = 'k8s' AND resource_kind IN ${WL}) FROM siem.config_risks WHERE 1 ${cl}) AS risky_workloads,
        (SELECT uniqExactIf(risk_id, check_id NOT LIKE 'K8S-RBAC%') FROM siem.config_risks WHERE scope = 'k8s' ${cl}) AS config_risks,
        (SELECT uniqExact(risk_id) FROM siem.config_risks WHERE scope = 'k8s' AND check_id LIKE 'K8S-RBAC%' ${cl}) AS rbac_risks,
        (SELECT count() FROM siem.events WHERE ${w.sql} AND family = 'k8s.audit' ${ecl}) AS audit_events,
        (SELECT count() FROM siem.alerts WHERE ${w.sql} AND has(groups, 'kubernetes')) AS k8s_alerts,
        (SELECT uniqExact(image) FROM (SELECT arrayJoin(images) AS image FROM siem.k8s_resources FINAL WHERE kind IN ${WL} ${cl})) AS images`, params),
      ch.query(`SELECT severity AS k, uniqExact(risk_id) AS n FROM siem.config_risks WHERE scope = 'k8s' ${cl} GROUP BY k`, params),
      ch.query(`SELECT namespace AS k, count() AS n FROM siem.k8s_resources FINAL WHERE kind IN ${WL} ${cl} GROUP BY k ORDER BY n DESC LIMIT 12`, params),
      ch.query(`SELECT kind AS k, count() AS n FROM siem.k8s_resources FINAL WHERE kind IN ${WL} ${cl} GROUP BY k ORDER BY n DESC`, params),
      ch.query(`SELECT cluster, max(ts) AS last_refresh, countIf(kind IN ${WL}) AS workloads, uniqExactIf(namespace, namespace != '') AS namespaces, countIf(kind IN ('RoleBinding', 'ClusterRoleBinding')) AS bindings
        FROM siem.k8s_resources FINAL GROUP BY cluster ORDER BY cluster`),
      ch.query("SELECT location AS cluster, max(ts) AS last_event, count() AS recent FROM siem.events WHERE family = 'k8s.audit' AND ts >= now() - INTERVAL 24 HOUR GROUP BY cluster"),
      ch.query("SELECT asset_id, anyLast(agent_version) AS collector_version, min(first_seen) AS first_seen, max(last_seen) AS last_seen FROM siem.assets WHERE asset_id LIKE 'k8s:%' GROUP BY asset_id")]);
    const now = Date.now(); const auditBy = Object.fromEntries(aud.map((a) => [a.cluster, a])); const assetBy = Object.fromEntries(assets.map((a) => [a.asset_id, a]));
    const clusters = inv.filter((c) => !req.query.cluster || c.cluster === req.query.cluster).map((c) => {
      const f = freshness(c.last_refresh, now); const a = auditBy[c.cluster]; const as = assetBy['k8s:' + c.cluster];
      return { cluster: c.cluster, last_refresh: c.last_refresh, freshness: f, workloads: Number(c.workloads), namespaces: Number(c.namespaces), bindings: Number(c.bindings),
        collector_version: as ? as.collector_version : '', first_seen: as ? as.first_seen : null, audit: a ? { last_event: a.last_event, events_24h: Number(a.recent) } : { last_event: null, events_24h: 0 } };
    });
    return { kpis: k[0], riskSeverity: sev, namespaces: ns, kinds, clusters, cluster_names: inv.map((c) => c.cluster), stale_after_min: STALE_MIN,
      scope_note: 'Counts of workloads, namespaces, risks and images are the CURRENT inventory (not time filtered). Audit events and alerts follow the time range.',
      health_note: 'Collection health is inferred from the newest inventory record. The collector sends no separate heartbeat, so a stopped collector and an idle cluster are told apart only by that age.',
      not_collected: catalog.not_collected };
  }));
  // kept for older links: the cluster list the selector uses
  app.get('/k8s/facets', ...h('read', async (req) => {
    const cl = req.query.cluster ? 'AND cluster = {cl:String}' : ''; const params = { cl: String(req.query.cluster || '').slice(0, 100) };
    const [namespaces, kinds, clusters] = await Promise.all([
      ch.query(`SELECT namespace AS k, count() AS n FROM siem.k8s_resources FINAL WHERE kind IN ${WL} AND namespace != '' ${cl} GROUP BY k ORDER BY k LIMIT 500`, params),
      ch.query(`SELECT kind AS k, count() AS n FROM siem.k8s_resources FINAL WHERE kind IN ${WL} ${cl} GROUP BY k ORDER BY n DESC`, params),
      ch.query('SELECT DISTINCT cluster AS k FROM siem.k8s_resources ORDER BY k')]);
    return { namespaces, kinds, clusters: clusters.map((c) => c.k), flags: Object.fromEntries(Object.entries(FLAGS).map(([id, v]) => [id, v[1]])) };
  }));

  // ============================================================ workload inventory
  app.get('/k8s/workloads', ...h('read', async (req) => {
    const c = [`kind IN ${WL}`]; const params = {}; const d = demo(req); if (d.sql !== '1') c.push(d.sql);
    for (const q of ['cluster', 'namespace']) { const v = ident(String(req.query[q] || '')); if (v) { params['f_' + q] = v; c.push(`${q} = {f_${q}:String}`); } }
    const kind = WL_KINDS.includes(req.query.kind) ? req.query.kind : ''; if (kind) { params.f_kind = kind; c.push('kind = {f_kind:String}'); }
    const outer = [];
    const sv = csv(req.query.severity, [...SEV, 'none']); if (sv.length) { params.sr = sv.map((s) => SEV_RANK[s]); outer.push('sev_rank IN {sr:Array(UInt8)}'); }
    for (const f of csv(req.query.flag, Object.keys(FLAGS))) outer.push(FLAGS[f][0]);
    if (req.query.image) { params.f_img = String(req.query.image).slice(0, 300); outer.push('arrayExists(i -> positionCaseInsensitive(i, {f_img:String}) > 0, images)'); }
    if (req.query.q) { params.f_q = String(req.query.q).slice(0, 100); outer.push('(positionCaseInsensitive(name, {f_q:String}) > 0 OR positionCaseInsensitive(namespace, {f_q:String}) > 0 OR arrayExists(i -> positionCaseInsensitive(i, {f_q:String}) > 0, images))'); }
    const p = paging(req, { risk: 'sev_rank {d}, risks DESC', name: 'name {d}', namespace: 'namespace {d}', kind: 'kind {d}', seen: 'ts {d}' }, 'risk', 'ASC', 'namespace, name');
    const inner = `SELECT w.cluster AS cluster, w.namespace AS namespace, w.kind AS kind, w.name AS name, w.uid AS uid, w.images AS images, w.privileged AS privileged, w.host_network AS host_network,
        w.host_pid AS host_pid, w.host_path AS host_path, w.run_as_root AS run_as_root, w.has_limits AS has_limits, w.service_account AS service_account, w.node AS node, w.replicas AS replicas, w.ts AS ts,
        w.synthetic AS synthetic, r.n_risks AS risks, if(r.n_risks > 0, r.worst_rank, 9) AS sev_rank
      FROM (SELECT * FROM siem.k8s_resources FINAL WHERE ${c.join(' AND ')}) AS w
      LEFT JOIN (SELECT cluster, namespace, resource_kind, resource_name, uniqExact(risk_id) AS n_risks, min(multiIf(severity = 'critical', 0, severity = 'high', 1, severity = 'medium', 2, 3)) AS worst_rank
        FROM siem.config_risks WHERE scope = 'k8s' GROUP BY cluster, namespace, resource_kind, resource_name) AS r
      ON w.cluster = r.cluster AND w.namespace = r.namespace AND w.kind = r.resource_kind AND w.name = r.resource_name`;
    const cond = outer.length ? 'WHERE ' + outer.join(' AND ') : '';
    const [rows, tot, last] = await Promise.all([
      ch.query(`SELECT * FROM (${inner}) ${cond} ORDER BY ${p.order} LIMIT {lim:UInt32} OFFSET {off:UInt32}`, { ...params, lim: p.limit, off: p.offset }),
      ch.query(`SELECT count() AS n FROM (${inner}) ${cond}`, params), clusterLast()]);
    const stale = STALE_MIN * 60 * 1000;
    return { rows: rows.map((r) => ({ ...r, risks: Number(r.risks), flags: flagsOf(r), image_refs: (r.images || []).map(parseImage), container_specs: (r.images || []).length, worst: r.sev_rank > 3 ? null : SEV[r.sev_rank],
      stale: (utcMs(last[r.cluster]) || 0) - (utcMs(r.ts) || 0) > stale })),
    total: Number(tot[0] ? tot[0].n : 0), limit: p.limit, offset: p.offset, sort: p.sort, order: p.dir, stale_after_min: STALE_MIN,
    note: 'Current inventory. A workload that has not been seen for several collection cycles is marked "not seen recently": it may have been deleted (deleted workloads are not removed from the inventory) or the collector may be failing.' };
  }));
  app.get('/k8s/workload', ...h('read', async (req) => {
    const cluster = ident(String(req.query.cluster || '')), namespace = String(req.query.namespace || ''), kind = String(req.query.kind || ''), name = String(req.query.name || '');
    if (!cluster || !WL_KINDS.includes(kind) || !NAME_RX.test(name) || (namespace && !NAME_RX.test(namespace))) return bad('cluster, kind and name are required (namespace for namespaced kinds)');
    const key = { cl: cluster, ns: namespace, kd: kind, nm: name };
    const [res, risks, ev, audit, last] = await Promise.all([
      ch.query('SELECT cluster, namespace, kind, name, uid, labels, images, privileged, host_network, host_pid, host_path, run_as_root, has_limits, service_account, node, replicas, ts, synthetic FROM siem.k8s_resources FINAL WHERE cluster = {cl:String} AND namespace = {ns:String} AND kind = {kd:String} AND name = {nm:String} LIMIT 1', key),
      ch.query(`SELECT * FROM (${RISK_LATEST} GROUP BY risk_id) WHERE cluster = {cl:String} AND namespace = {ns:String} AND resource_kind = {kd:String} AND resource_name = {nm:String} ORDER BY multiIf(severity = 'critical', 0, severity = 'high', 1, severity = 'medium', 2, 3)`, { scope: 'k8s', ...key }),
      ch.query("SELECT data, ts FROM siem.events WHERE family = 'k8s.inventory' AND asset_id = {a:String} AND message = {m:String} AND ts >= now() - INTERVAL 7 DAY ORDER BY ts DESC LIMIT 1", { a: 'k8s:' + cluster, m: `k8s ${kind} ${namespace}/${name}` }),
      ch.query(`SELECT event_id, ts, severity, rule_description, user, message, JSONExtractString(data, 'verb') AS verb, JSONExtractInt(data, 'response_code') AS code FROM siem.events
        WHERE family = 'k8s.audit' AND ts >= now() - INTERVAL 7 DAY AND location = {cl:String} AND JSONExtractString(data, 'namespace') = {ns:String} AND JSONExtractString(data, 'name') = {nm:String} ORDER BY ts DESC LIMIT 10`, key),
      clusterLast()]);
    if (!res[0]) return { __status: 404, error: 'workload not found' };
    const r = res[0]; const det = ev[0] ? parseJson(ev[0].data) : null; const hasDetail = !!(det && Array.isArray(det.containers));
    const fresh = freshness(r.ts, utcMs(last[cluster]) || Date.now(), STALE_MIN);
    return { resource: { ...r, flags: flagsOf(r), image_refs: (r.images || []).map(parseImage), stale: fresh.state === 'stale' }, detail_ts: ev[0] ? ev[0].ts : null,
      detail: hasDetail ? { containers: det.containers.map((c) => ({ ...c, image_parts: parseImage(c.image) })), annotations: det.annotations || null, pod_security_context: det.pod_security_context || null,
        ready_replicas: det.ready_replicas ?? null, phase: det.phase || null, truncated: det.truncated || [] } : null,
      detail_note: hasDetail ? (det.truncated && det.truncated.length ? `Some detail was dropped to fit the record: ${det.truncated.join(', ')}.` : '') : (ev[0] ? 'The newest inventory record for this workload has no container detail (collected by an older collector version, or cut to fit).' : 'No inventory record for this workload in the last 7 days, so container detail is unavailable.'),
      risks: risks.map((x) => ({ ...x, explain: explain(x.check_id) })), audit: audit.map((a) => ({ ...a, outcome: outcomeOf(a.code) })),
      not_collected: catalog.not_collected };
  }));

  // ============================================================ risk findings
  app.get('/k8s/risks', ...h('read', async (req) => {
    const c = []; const params = { scope: 'k8s' }; const d = demo(req); if (d.sql !== '1') c.push(d.sql);
    for (const q of ['cluster', 'namespace']) { const v = ident(String(req.query[q] || '')); if (v) { params['f_' + q] = v; c.push(`${q} = {f_${q}:String}`); } }
    const sv = csv(req.query.severity, SEV); if (sv.length) { params.sev = sv; c.push('severity IN {sev:Array(String)}'); }
    if (req.query.kind === 'rbac') c.push("check_id LIKE 'K8S-RBAC%'");
    if (req.query.kind === 'workload') c.push("check_id NOT LIKE 'K8S-RBAC%'");
    if (req.query.name) { params.nm = String(req.query.name).slice(0, 200); c.push('resource_name = {nm:String}'); }
    if (/^K8S-[A-Z0-9-]{1,20}$/.test(String(req.query.check || ''))) { params.chk = req.query.check; c.push('check_id = {chk:String}'); }
    if (req.query.q) { params.f_q = String(req.query.q).slice(0, 100); c.push('(positionCaseInsensitive(resource_name, {f_q:String}) > 0 OR positionCaseInsensitive(title, {f_q:String}) > 0 OR positionCaseInsensitive(evidence, {f_q:String}) > 0)'); }
    const p = paging(req, { severity: 'multiIf(severity = \'critical\', 0, severity = \'high\', 1, severity = \'medium\', 2, 3) {d}', resource: 'resource_name {d}', seen: 'last_seen {d}', first: 'first_seen {d}' }, 'severity', 'ASC', 'resource_name, check_id');
    const base = `SELECT * FROM (${RISK_LATEST} GROUP BY risk_id) ${c.length ? 'WHERE ' + c.join(' AND ') : ''}`;
    const [rows, tot, last] = await Promise.all([ch.query(`${base} ORDER BY ${p.order} LIMIT {lim:UInt32} OFFSET {off:UInt32}`, { ...params, lim: p.limit, off: p.offset }),
      ch.query(`SELECT count() AS n FROM (${base})`, params), clusterLast()]);
    const stale = STALE_MIN * 60 * 1000;
    return { rows: rows.map((x) => ({ ...x, rbac: /^K8S-RBAC/.test(x.check_id), explain: explain(x.check_id), not_seen_recently: (utcMs(last[x.cluster]) || 0) - (utcMs(x.last_seen) || 0) > stale })),
      total: Number(tot[0] ? tot[0].n : 0), limit: p.limit, offset: p.offset, sort: p.sort, order: p.dir, stale_after_min: STALE_MIN,
      note: 'A finding is the latest observation of one check on one resource. "Not seen recently" means the collector has reported on that cluster since, but not on this finding: it may have been fixed or the resource removed. Recommendations are text only; this application changes nothing in a cluster.' };
  }));

  // ============================================================ RBAC and configuration
  app.get('/k8s/rbac', ...h('read', async (req) => {
    const params = { hrs: RBAC_WINDOW_H }; let cl = '';
    const cluster = ident(String(req.query.cluster || '')); if (cluster) { params.a = 'k8s:' + cluster; cl = 'AND asset_id = {a:String}'; }
    const d = demo(req);
    const [raw, riskRows, badRows] = await Promise.all([
      ch.query(`SELECT JSONExtractString(data, 'cluster') AS b_cluster, JSONExtractString(data, 'kind') AS b_kind, JSONExtractString(data, 'namespace') AS b_ns, JSONExtractString(data, 'name') AS b_name,
        argMax(data, ts) AS payload, max(ts) AS last_seen, max(synthetic) AS is_demo FROM siem.events WHERE family = 'k8s.rbac' AND ts >= now() - INTERVAL {hrs:UInt32} HOUR ${cl} AND ${d.sql}
        GROUP BY b_cluster, b_kind, b_ns, b_name HAVING b_name != '' ORDER BY b_cluster, b_kind, b_ns, b_name LIMIT ${RBAC_FETCH}`, params),
      ch.query(`SELECT * FROM (${RISK_LATEST} GROUP BY risk_id) WHERE check_id LIKE 'K8S-RBAC%'`, { scope: 'k8s' }),
      // records an older processor cut mid-JSON: the query above cannot read them (it drops them), so they are counted here instead of vanishing
      ch.query(`SELECT uniqExact(message) AS n FROM siem.events WHERE family = 'k8s.rbac' AND ts >= now() - INTERVAL {hrs:UInt32} HOUR ${cl} AND ${d.sql} AND NOT isValidJSON(data)`, params)]);
    const risksBy = {}; for (const r of riskRows) (risksBy[`${r.cluster}|${r.namespace}|${r.resource_kind}|${r.resource_name}`] ||= []).push({ check_id: r.check_id, title: r.title, severity: r.severity, evidence: r.evidence, last_seen: r.last_seen });
    let unreadable = Number(badRows[0] ? badRows[0].n : 0); const all = [];
    for (const r of raw) {
      const p = parseJson(r.payload); if (!p) { unreadable++; continue; }
      const inferred = rbacFacts(p); const detected = risksBy[`${r.b_cluster}|${r.b_ns}|${r.b_kind}|${r.b_name}`] || [];
      all.push({ cluster: r.b_cluster, kind: r.b_kind, namespace: r.b_ns, name: r.b_name, scope: r.b_kind === 'ClusterRoleBinding' ? 'cluster' : 'namespace', last_seen: r.last_seen, synthetic: Number(r.is_demo),
        observed: { role_ref: p.role_ref || '', subjects: (p.subjects || []).slice(0, 50), rules: (p.rules || []).slice(0, 50), rules_resolved: Array.isArray(p.rules) && p.rules.length > 0, truncated: p.truncated || [] },
        inferred, detected, worst: worstSev([...inferred, ...detected]) });
    }
    const ns = ident(String(req.query.namespace || '')); const kind = ['RoleBinding', 'ClusterRoleBinding'].includes(req.query.kind) ? req.query.kind : '';
    const flags = csv(req.query.flag, ['cluster_admin', 'wildcard_all', 'wildcard_verbs', 'secrets_read', 'exec', 'escalation', 'anonymous', 'broad_group', 'broad']); const q = String(req.query.q || '').toLowerCase().slice(0, 100);
    let rows = all.filter((b) => (!ns || b.namespace === ns) && (!kind || b.kind === kind)
      && flags.every((f) => (f === 'broad' ? b.worst <= 1 : b.inferred.some((x) => x.id === f)))
      && (!q || b.name.toLowerCase().includes(q) || b.observed.role_ref.toLowerCase().includes(q) || b.observed.subjects.some((s) => String((s && s.name) || '').toLowerCase().includes(q))));
    const sas = {}; for (const b of rows) for (const s of b.observed.subjects) if (s && s.kind === 'ServiceAccount') { const k = `${s.namespace || b.namespace}/${s.name}`; const e = (sas[k] ||= { namespace: s.namespace || b.namespace, name: s.name, bindings: [], worst: 9 }); if (e.bindings.length < 10) e.bindings.push(`${b.kind}/${b.name}`); e.worst = Math.min(e.worst, b.worst); }
    rows.sort((a, b) => a.worst - b.worst || a.cluster.localeCompare(b.cluster) || a.namespace.localeCompare(b.namespace) || a.name.localeCompare(b.name));
    const total = rows.length; const limit = [25, 50, 100, 200].includes(Number(req.query.limit)) ? Number(req.query.limit) : 50; const offset = Math.min(Math.max(parseInt(req.query.offset || '0', 10) || 0, 0), MAX_OFFSET);
    return { rows: rows.slice(offset, offset + limit).map((b) => ({ ...b, worst: b.worst > 3 ? null : SEV[b.worst] })), total, limit, offset, window_h: RBAC_WINDOW_H, fetched: raw.length, capped: raw.length >= RBAC_FETCH, unreadable,
      service_accounts: Object.values(sas).sort((a, b) => a.worst - b.worst || a.name.localeCompare(b.name)).slice(0, 100).map((s) => ({ ...s, worst: s.worst > 3 ? null : SEV[s.worst] })),
      note: `Bindings are those reported by the collector in the last ${RBAC_WINDOW_H} h. "Observed" is what the collector read (subjects and the rules of the referenced role, at most 50 rules). "Inferred" is what that implies; it shows what a subject could do, not that it did. Pods' use of service accounts, aggregated ClusterRoles and Kubernetes API server settings are not collected.` };
  }));

  // ============================================================ audit events
  const AUDIT_FIELDS = `event_id, ts, location AS cluster, severity, rule_id, rule_description, user, src_ip, message, synthetic, JSONExtractString(data, 'verb') AS verb,
    JSONExtractString(data, 'resource') AS res_kind, JSONExtractString(data, 'subresource') AS subres, JSONExtractString(data, 'namespace') AS obj_ns, JSONExtractString(data, 'name') AS obj_name, JSONExtractInt(data, 'response_code') AS code`;
  app.get('/k8s/audit', ...h('read', async (req) => {
    const w = where(req, { ts: 'ts', sev: 'severity', q: ['message', 'rule_description'], user: 'user', synthetic: 'synthetic' }); const params = { ...w.params }; const c = [w.sql, "family = 'k8s.audit'"];
    const cluster = ident(String(req.query.cluster || '')); if (cluster) { params.c = cluster; c.push('location = {c:String}'); }
    if (/^[a-z]{2,20}$/.test(String(req.query.verb || ''))) { params.v = req.query.verb; c.push("JSONExtractString(data, 'verb') = {v:String}"); }
    if (/^[a-z0-9.\/-]{1,64}$/.test(String(req.query.resource || ''))) { params.r = req.query.resource; c.push("concat(JSONExtractString(data, 'resource'), if(JSONExtractString(data, 'subresource') != '', concat('/', JSONExtractString(data, 'subresource')), '')) = {r:String}"); }
    if (/^[a-z0-9-]{1,63}$/.test(String(req.query.ns || ''))) { params.n = req.query.ns; c.push("JSONExtractString(data, 'namespace') = {n:String}"); }
    if (Object.prototype.hasOwnProperty.call(OUTCOME_SQL, req.query.outcome)) c.push(OUTCOME_SQL[req.query.outcome].replace(/\bcode\b/g, "JSONExtractInt(data, 'response_code')"));
    const p = paging(req, { ts: 'ts {d}', severity: 'severity {d}' }, 'ts', 'DESC', 'event_id'); const cond = c.join(' AND ');
    const [rows, tot, span] = await Promise.all([
      ch.query(`SELECT ${AUDIT_FIELDS} FROM siem.events WHERE ${cond} ORDER BY ${p.order} LIMIT {lim:UInt32} OFFSET {off:UInt32}`, { ...params, lim: p.limit, off: p.offset }),
      ch.query(`SELECT count() AS n FROM (SELECT 1 FROM siem.events WHERE ${cond} LIMIT 10001)`, params),
      ch.query("SELECT min(ts) AS oldest, max(ts) AS newest FROM siem.events WHERE family = 'k8s.audit'")]);
    const n = Number(tot[0] ? tot[0].n : 0); const anyAudit = !!(span[0] && span[0].newest && !String(span[0].newest).startsWith('1970'));
    return { rows: rows.map((r) => ({ ...r, resource: r.subres ? `${r.res_kind}/${r.subres}` : r.res_kind, outcome: outcomeOf(r.code) })), total: Math.min(n, 10000), total_capped: n > 10000, limit: p.limit, offset: p.offset,
      range: { from: w.time.from, to: w.time.to }, oldest_stored: anyAudit ? span[0].oldest : null, newest_stored: anyAudit ? span[0].newest : null, any_audit_events: anyAudit,
      retention_days: RETENTION_DAYS || null,
      retention_note: RETENTION_DAYS ? `Events older than ${RETENTION_DAYS} days are removed by a ClickHouse TTL.` : 'The configured retention is not known to the API (set RETENTION_DAYS on the api service). The oldest stored audit event is shown instead.',
      note: 'Audit events arrive only if the API server is configured to send them to the audit webhook (docs/kubernetes.md). "Outcome" comes from the HTTP response code the API server recorded; it is not recorded for every audit stage.' };
  }));
  app.get('/k8s/audit/:id', ...h('read', async (req) => {
    const id = String(req.params.id || ''); if (!/^[A-Za-z0-9._-]{1,80}$/.test(id)) return bad('invalid event id');
    const r = await ch.query("SELECT event_id, ts, ingest_ts, location AS cluster, severity, rule_id, rule_description, rule_groups, mitre_ids, user, src_ip, message, data, synthetic FROM siem.events WHERE family = 'k8s.audit' AND event_id = {id:String} LIMIT 1", { id });
    if (!r[0]) return { __status: 404, error: 'audit event not found' };
    const p = parseJson(r[0].data) || {}; const { data, ...rest } = r[0];
    return { event: { ...rest, outcome: outcomeOf(p.response_code) }, request: { verb: p.verb || '', resource: p.resource || '', subresource: p.subresource || '', namespace: p.namespace || '', name: p.name || '', stage: p.stage || '',
      response_code: p.response_code ?? null, user_groups: (p.groups || []).slice(0, 30), source_ips: (p.source_ips || []).slice(0, 5), user_agent: p.user_agent || '', request_uri: p.request_uri || '' },
      parsed: !!parseJson(r[0].data), note: 'Request bodies and response bodies are not part of the audit events this application stores.' };
  }));

  // ============================================================ images
  app.get('/k8s/images', ...h('read', async (req) => {
    const c = [`kind IN ${WL}`]; const params = {}; const d = demo(req); if (d.sql !== '1') c.push(d.sql);
    for (const q of ['cluster', 'namespace']) { const v = ident(String(req.query[q] || '')); if (v) { params['f_' + q] = v; c.push(`${q} = {f_${q}:String}`); } }
    const outer = ["image != ''"];
    if (req.query.q) { params.f_q = String(req.query.q).slice(0, 200); outer.push('positionCaseInsensitive(image, {f_q:String}) > 0'); }
    if (req.query.tag === 'mutable') outer.push('mutable_tag = 1'); if (req.query.tag === 'pinned') outer.push("position(image, '@') > 0");
    const p = paging(req, { workloads: 'workloads {d}', image: 'image {d}', findings: 'findings {d}' }, 'workloads', 'DESC', 'image');
    const inner = `SELECT w.image AS image, w.workloads AS workloads, w.used_by AS used_by, w.clusters AS clusters, w.mutable_tag AS mutable_tag, s.pkgs AS pkgs, s.scanned_ts AS scanned_ts, coalesce(v.n, 0) AS findings
      FROM (SELECT image, count() AS workloads, groupUniqArray(5)(concat(cluster, '/', namespace, '/', kind, '/', name)) AS used_by, groupUniqArray(3)(cluster) AS clusters,
          toUInt8(position(image, '@') = 0 AND (endsWith(image, ':latest') OR position(splitByChar('/', image)[-1], ':') = 0)) AS mutable_tag
        FROM (SELECT cluster, namespace, kind, name, arrayJoin(images) AS image FROM siem.k8s_resources FINAL WHERE ${c.join(' AND ')}) GROUP BY image) AS w
      LEFT JOIN (SELECT image, max(pkg_count) AS pkgs, max(ts) AS scanned_ts FROM siem.container_images FINAL GROUP BY image) AS s ON w.image = s.image
      LEFT JOIN (SELECT image, uniqExact(finding_id) AS n FROM siem.vuln_state WHERE scope = 'image' GROUP BY image) AS v ON w.image = v.image`;
    const cond = 'WHERE ' + outer.join(' AND ');
    const [rows, tot] = await Promise.all([ch.query(`SELECT * FROM (${inner}) ${cond} ORDER BY ${p.order} LIMIT {lim:UInt32} OFFSET {off:UInt32}`, { ...params, lim: p.limit, off: p.offset }),
      ch.query(`SELECT count() AS n FROM (${inner}) ${cond}`, params)]);
    return { rows: rows.map((r) => { const scanned = r.scanned_ts && !String(r.scanned_ts).startsWith('1970'); return { ...r, workloads: Number(r.workloads), ...parseImage(r.image),
      scan: scanned ? { state: 'scanned', packages: Number(r.pkgs), findings: Number(r.findings), at: r.scanned_ts } : { state: 'not_scanned', findings: Number(r.findings) },
      provenance: { state: 'not_collected' } }; }), total: Number(tot[0] ? tot[0].n : 0), limit: p.limit, offset: p.offset,
    note: 'Image content is not scanned from Kubernetes. A scan result appears only when the same image reference was inventoried by the Docker collector on a host; "not scanned" is not "no vulnerabilities". Signatures, SBOMs and provenance are not collected.' };
  }));
};
module.exports._pure = { parseImage, freshness, flagsOf, outcomeOf, explain, rbacFacts, worstSev, paging, csv, ident, utcMs, FLAGS, WL_KINDS, STALE_MIN, OUTCOME_SQL };
module.exports._catalog = catalog;
