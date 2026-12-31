'use strict';
// OWASP mapping: reading the stored data. Read-only. Each source and each telemetry check reports how it went; a query that fails is "unavailable", never "nothing found".
// Queries tell ClickHouse to FAIL rather than return part of an answer; where a row limit is needed it is asked for explicitly and reported as "partial".
const ch = require('../ch');
const attrs = require('../assetattrs');
const ports = require('../routes/ports').helpers;
const M = require('../recommend/model');
const recCollect = require('../recommend/collect');
const { reasonFor } = require('../report/collect');
const O = require('./model');
const { clip, plural, bandOf, iso, LINK, baseUser } = M;

const STRICT = " SETTINGS read_overflow_mode = 'throw', result_overflow_mode = 'throw', timeout_overflow_mode = 'throw'";
const q = (sql, params) => ch.query(sql + STRICT, params);
const ROW_LIMIT = 5000;                // rule/host (or similar) groups read per source; more is reported as partial
const uniq = (list) => [...new Set((list || []).filter(Boolean).map(String))];

// ------------------------------------------------------------------ is the telemetry there at all? hosts = asset ids that sent it
const T_EVENTS = {
  web_logs: "decoder = 'web-accesslog' OR has(rule_groups, 'accesslog')",
  auth_logs: "hasAny(rule_groups, ['authentication_failed', 'authentication_failures', 'authentication_success', 'invalid_login']) OR decoder IN ('sshd', 'pam', 'su', 'sudo')",
  host_logs: "family = 'log'",
  k8s_audit: "family = 'k8s.audit'",
  k8s_inventory: "family IN ('k8s.inventory', 'k8s.rbac')",
  container_runtime: "family = 'container.runtime'",
};
async function readTelemetry(p, asset, now = Date.now()) {
  const out = {}; const only = asset ? ' AND asset_id = {asset:String}' : ''; const pr = asset ? { ...p, asset } : p;
  const put = (key, rows) => {
    const last = iso(rows.reduce((a, r) => (String(r.seen || '') > a ? String(r.seen) : a), '')) || '';
    // stale: data arrives, but the newest is older than this kind normally leaves. A kind with no limit (file integrity records only changes) is never called stale
    const limit = O.CATALOG.telemetry[key].stale_hours;
    out[key] = rows.length ? { state: 'receiving', hosts: rows.length, last_ts: last, stale: !!(limit && last && now - Date.parse(last) > limit * 3600000) } : { state: 'none', hosts: 0 };
  };
  async function check(key, sql, params = pr) {
    try { put(key, await q(sql, params)); }
    catch (e) { console.error(`owasp: telemetry ${key} failed:`, String(e.message).slice(0, 200)); out[key] = { state: 'unavailable', hosts: 0, reason: reasonFor(e) }; }
  }
  await Promise.all([
    ...Object.entries(T_EVENTS).map(([key, cond]) => check(key, `SELECT asset_id, toString(max(ts)) AS seen FROM siem.events WHERE ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)} AND (${cond})${only} GROUP BY asset_id LIMIT ${ROW_LIMIT}`)),
    check('container_inventory', `SELECT asset_id, toString(max(ts)) AS seen FROM siem.containers WHERE ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)}${only} GROUP BY asset_id LIMIT ${ROW_LIMIT}`),
    check('file_integrity', `SELECT asset_id, toString(max(last_ts)) AS seen FROM siem.fim_state WHERE 1${only} GROUP BY asset_id LIMIT ${ROW_LIMIT}`),
    check('listening_ports', `SELECT asset_id, toString(max(ts)) AS seen FROM siem.connections WHERE ts > now() - INTERVAL 24 HOUR${only} GROUP BY asset_id LIMIT ${ROW_LIMIT}`),
    check('agent_status', `SELECT asset_id, toString(max(last_seen)) AS seen FROM siem.assets WHERE kind = 'host'${only} GROUP BY asset_id LIMIT ${ROW_LIMIT}`),
    check('ueba', `SELECT detection, toString(max(ts)) AS seen FROM siem.ueba_runs WHERE ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)} AND status = 'ok' GROUP BY detection LIMIT 20`, p),
    check('software_inventory', `SELECT asset_id, toString(max(ts)) AS seen FROM siem.software_inventory WHERE 1${only} GROUP BY asset_id LIMIT ${ROW_LIMIT}`),
  ]);
  // inventory without a vulnerability feed cannot find anything: that is not "monitored"
  try { if (!Number((await q('SELECT count() AS n FROM (SELECT cve_id FROM siem.cve_feed LIMIT 1)'))[0].n)) out.software_inventory = { state: 'none', hosts: 0, reason: 'no vulnerability feed is loaded' }; }
  catch (e) { out.software_inventory = { state: 'unavailable', hosts: 0, reason: reasonFor(e) }; }
  // Kubernetes records carry the collector's id, not a monitored host; UEBA is a run of the engine, not a host
  if (out.ueba.state === 'receiving') out.ueba.hosts = null;
  return out;
}

// ------------------------------------------------------------------ evidence per source -> raw rows (one per rule/check/... and host)
const SOURCES = {
  async alerts(p, only) {
    return q(`SELECT a.rule_id AS rule_id, a.asset_id AS asset_id, any(a.hostname) AS host_name, argMax(a.description, a.level) AS rule_name, max(a.level) AS max_level, count() AS n,
        countIf(s.st = 'false_positive') AS n_fp, countIf(s.st = 'resolved') AS n_resolved, countIf(s.st = 'escalated') AS n_escalated, countIf(s.st = 'investigating') AS n_investigating, toString(min(a.ts)) AS first_at, toString(max(a.ts)) AS last_at,
        groupUniqArrayArray(40)(a.groups) AS rule_groups, groupUniqArrayArray(20)(a.mitre_ids) AS mitre, groupUniqArray(20)(a.user) AS users, groupUniqArray(20)(a.src_ip) AS srcs, argMax(a.alert_id, a.ts) AS latest_id
      FROM (SELECT * FROM siem.alerts FINAL WHERE ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)}${only}) AS a
      LEFT JOIN (SELECT alert_id, argMax(status, updated_ts) AS st FROM siem.alert_status GROUP BY alert_id) AS s ON s.alert_id = a.alert_id
      GROUP BY a.rule_id, a.asset_id ORDER BY max_level DESC, n DESC, a.rule_id, a.asset_id LIMIT ${ROW_LIMIT + 1}`, p);
  },
  async vulnerabilities(p, only) {
    const { VULN_CTE } = require('../routes/intel');
    return q(`${VULN_CTE} SELECT package, scope, asset_id, any(hostname) AS host_name, count() AS n, uniqExact(cve_id) AS cve_count, arraySlice(arrayReverseSort(groupArray((cvss, cve_id))), 1, 6) AS top, argMax(finding_id, (status IN ('open', 'in_progress', 'acknowledged'), indexOf(['low','medium','high','critical'], severity), cvss)) AS top_finding,
        countIf(status IN ('open', 'in_progress', 'acknowledged')) AS n_open, countIf(status = 'false_positive') AS n_fp, countIf(status IN ('in_progress', 'acknowledged')) AS n_working, toString(max(scan_ts)) AS scanned_at, argMax(severity, (status IN ('open', 'in_progress', 'acknowledged'), indexOf(['low','medium','high','critical'], severity))) AS worst,
        countIf(exploit_known = 1) AS exploited, toString(min(first_seen)) AS first_at, toString(max(last_seen)) AS last_at
      FROM f WHERE 1${only} GROUP BY package, scope, asset_id ORDER BY indexOf(['low','medium','high','critical'], worst) DESC, n_open DESC, package, asset_id LIMIT ${ROW_LIMIT + 1}`, p);
  },
  async config(p, only) {
    return q(`SELECT check_id, asset_id, cluster, any(title) AS check_title, argMax(severity, indexOf(['low','medium','high','critical'], severity)) AS top_severity, uniqExact(risk_id) AS n,
        groupUniqArray(6)(concat(resource_kind, ' ', namespace, '/', resource_name)) AS resources, toString(min(ts)) AS first_at, toString(max(ts)) AS last_at
      FROM siem.config_risks WHERE ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)}${only} GROUP BY check_id, asset_id, cluster ORDER BY indexOf(['low','medium','high','critical'], top_severity) DESC, check_id, asset_id LIMIT ${ROW_LIMIT + 1}`, p);
  },
  async ports(p, only, asset) {
    const [listeners, approved] = [await ports.listeners(asset ? { asset } : {}), await ports.approvedPorts().catch(() => [])];
    const map = new Map();
    for (const l of listeners) {
      const a = ports.assess(l, approved); if (a.verdict !== 'risky') continue;
      const proto = l.proto.startsWith('udp') ? 'udp' : 'tcp'; const key = `${proto}/${l.port}|${l.asset_id}`;
      const g = map.get(key) || map.set(key, { port: l.port, proto, asset_id: l.asset_id, host_name: l.hostname, service: a.service, why: a.why, binds: [], last_at: '' }).get(key);
      g.binds.push(l.ip || 'all addresses'); if (String(l.ts) > g.last_at) g.last_at = String(l.ts);
    }
    return [...map.values()];
  },
  async agent_health(p, only, asset) {
    const one = asset ? ' AND asset_id = {asset:String}' : ''; const pr = asset ? { asset } : {};
    const silent = await q(`SELECT asset_id, anyLast(hostname) AS host_name, toString(max(last_seen)) AS seen_at FROM siem.assets WHERE kind = 'host'${one} GROUP BY asset_id HAVING max(last_seen) < now() - INTERVAL 24 HOUR LIMIT ${ROW_LIMIT}`, pr);
    const errs = await q(`SELECT asset_id, any(hostname) AS host_name, count() AS n, groupUniqArray(8)(concat(source, ': ', state)) AS problems, toString(max(reported_ts)) AS seen_at FROM siem.log_source_health FINAL
      WHERE state IN ('permission_denied', 'error') AND reported_ts > now() - INTERVAL 7 DAY${one} GROUP BY asset_id LIMIT ${ROW_LIMIT}`, pr);
    return [...silent.map((r) => ({ ...r, kind: 'silent' })), ...errs.map((r) => ({ ...r, kind: 'sources' }))];
  },
  async ueba(p, only) {
    return q(`SELECT f.finding_id AS finding_id, f.detection AS detection, f.asset_id AS asset_id, f.hostname AS host_name, f.user AS user, f.title AS finding_title, f.severity AS sev, f.confidence AS conf, s.st AS finding_state,
        toString(f.first_seen) AS first_at, toString(f.ts) AS last_at
      FROM (SELECT * FROM siem.ueba_findings FINAL WHERE ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)}${only}) AS f
      LEFT JOIN (SELECT finding_id, status AS st FROM siem.ueba_finding_status FINAL) AS s ON s.finding_id = f.finding_id ORDER BY f.ts DESC LIMIT ${ROW_LIMIT + 1}`, p);
  },
};

// ------------------------------------------------------------------ raw row -> the parts of an evidence item (mapping fields are added per category)
const host = (ctx, id, name) => (id || name ? [{ id: id || '', name: clip((ctx.assets.get(id) || {}).hostname || name || id, 120) }] : []);
const SHAPE = {
  alerts(r, ctx, range) {
    const n = Number(r.n); const fp = Number(r.n_fp); const res = Number(r.n_resolved); const open = n - fp - res;
    const status = open > 0 ? 'open' : res > 0 ? 'resolved' : 'false_positive';
    const triage = status !== 'open' ? status : Number(r.n_escalated) ? 'escalated' : Number(r.n_investigating) ? 'investigating' : 'new';
    return { triage, count: n, count_label: 'alerts', raw: { rule_id: r.rule_id, groups: r.rule_groups || [], mitre: r.mitre || [] }, key: `alerts|${r.rule_id}|${r.asset_id}`, underlying: r.rule_id, title: clip(r.rule_name || r.rule_id, 180),
      evidence: `${plural(n, 'alert')} of rule ${r.rule_id}, highest level ${r.max_level}${(r.mitre || []).length ? '; ATT&CK ' + r.mitre.slice(0, 5).join(', ') : ''}`,
      severity: bandOf(Number(r.max_level)), status, status_text: `${open} open or untriaged, ${res} resolved, ${fp} false positive`, open: open > 0, hosts: host(ctx, r.asset_id, r.host_name), first_ts: iso(r.first_at), last_ts: iso(r.last_at),
      users: uniq((r.users || []).map(baseUser)), sources: uniq(r.srcs), links: [{ label: 'Latest alert', href: LINK.alert(r.latest_id) }, { label: 'All alerts of this rule', href: LINK.rule(r.rule_id, range) }] };
  },
  vulnerabilities(r, ctx) {
    const open = Number(r.n_open); const n = Number(r.n); const fp = Number(r.n_fp);
    const scored = (r.top || []).map((t) => `${clip(t[1], 40)}${Number(t[0]) > 0 ? ' (CVSS ' + Number(t[0]).toFixed(1) + ')' : ''}`);
    return { triage: open > 0 ? (Number(r.n_working) ? 'investigating' : 'new') : fp === n ? 'false_positive' : 'resolved', count: Number(r.cve_count), count_label: 'vulnerabilities', observed_ts: iso(r.scanned_at), raw: {}, key: `vulnerabilities|${r.scope}|${r.package}|${r.asset_id}`, underlying: r.package, title: `${clip(r.package, 80)}: ${plural(r.cve_count, 'known vulnerability', 'known vulnerabilities')}${r.scope === 'image' ? ' in a container image' : ''}`,
      evidence: `${scored.join(', ')}${Number(r.cve_count) > scored.length ? ' and more' : ''}${Number(r.exploited) ? '; at least one marked known exploited' : ''}`,
      severity: M.SEVERITIES.includes(r.worst) ? r.worst : 'medium', status: open > 0 ? 'open' : fp === n ? 'false_positive' : 'resolved', status_text: `${open} open, ${n - open} closed`, open: open > 0,
      hosts: host(ctx, r.asset_id, r.host_name), first_ts: iso(r.first_at), last_ts: iso(r.last_at), users: [], sources: [], links: [...(r.top_finding ? [{ label: 'Guided remediation (most severe finding)', href: `#/remediation?id=${encodeURIComponent(r.top_finding)}` }] : []), { label: 'Findings for this package', href: LINK.package(r.package) }] };
  },
  config(r, ctx) {
    const known = ctx.assets.has(r.asset_id); const name = known ? '' : r.cluster || r.asset_id;
    return { triage: 'new', count: Number(r.n), count_label: 'failing resources', raw: { check_id: r.check_id }, key: `config|${r.check_id}|${r.asset_id}|${r.cluster}`, underlying: r.check_id, title: clip(r.check_title, 180),
      evidence: `${plural(r.n, 'resource')} failed check ${r.check_id}: ${(r.resources || []).slice(0, 3).map((x) => clip(x, 90)).join('; ')}`,
      severity: M.SEVERITIES.includes(r.top_severity) ? r.top_severity : 'medium', status: 'open', status_text: 'reported in the selected range (checks report failures only)', open: true,
      hosts: host(ctx, known ? r.asset_id : '', known ? '' : name), first_ts: iso(r.first_at), last_ts: iso(r.last_at), users: [], sources: [], links: [{ label: 'Configuration assessment', href: LINK.check() }] };
  },
  ports(r, ctx) {
    return { triage: 'new', count: uniq(r.binds).length, count_label: 'listening addresses', observed_ts: iso(r.last_at), raw: { port: r.port }, key: `ports|${r.proto}/${r.port}|${r.asset_id}`, underlying: `${r.port}/${r.proto}`, title: `${r.service} (${r.port}/${r.proto}) listening beyond the host`,
      evidence: `Latest snapshot: listening on ${uniq(r.binds).slice(0, 4).join(', ')}. ${r.why}`, severity: r.port === 2375 ? 'critical' : 'high', status: 'current', status_text: 'in the latest snapshot', open: true,
      hosts: host(ctx, r.asset_id, r.host_name), first_ts: '', last_ts: iso(r.last_at), users: [], sources: [], links: [{ label: 'Listeners on this port', href: LINK.port(r.port) }] };
  },
  agent_health(r, ctx) {
    const silent = r.kind === 'silent';
    return { triage: 'new', observed_ts: iso(r.seen_at), raw: {}, key: `agent_health|${r.kind}|${r.asset_id}`, underlying: silent ? 'no data for 24 hours' : 'unreadable log sources', title: silent ? 'Host has stopped reporting' : 'Agent cannot read some log sources',
      evidence: silent ? `No data since ${iso(r.seen_at) || 'an unknown time'}.` : (r.problems || []).map((x) => clip(x, 100)).join('; '), severity: 'medium', status: 'current', status_text: 'current agent state', open: true,
      hosts: host(ctx, r.asset_id, r.host_name), first_ts: '', last_ts: iso(r.seen_at), users: [], sources: [], links: r.asset_id ? [{ label: 'Host overview', href: LINK.host(r.asset_id) }] : [] };
  },
  ueba(r, ctx) {
    const st = r.finding_state || ''; const status = st === 'false_positive' || st === 'expected' ? 'false_positive' : st === 'resolved' ? 'resolved' : 'open';
    const triage = status !== 'open' ? status : st === 'investigating' ? 'investigating' : st === 'escalated' ? 'escalated' : 'new';
    return { triage, raw: { detection: r.detection }, key: `ueba|${r.finding_id}`, underlying: r.detection, title: clip(r.finding_title, 180), evidence: `UEBA finding ${r.finding_id} (anomaly, ${r.conf} confidence in the baseline)`,
      severity: M.SEVERITIES.includes(r.sev) ? r.sev : 'low', status, status_text: st || 'open', open: status === 'open', hosts: host(ctx, r.asset_id, r.host_name), first_ts: iso(r.first_at), last_ts: iso(r.last_at),
      users: uniq([baseUser(r.user)]), sources: [], links: [{ label: 'UEBA', href: LINK.ueba() }] };
  },
};
const mapped = (shaped, source, mapping, row) => {
  const { raw, ...rest } = shaped;
  return { ...rest, key: `${shaped.key}|${mapping.id}`, finding_id: O.findingId(mapping.category, source, O.IDENTITY[source](row)), category: mapping.category, source, ref: refOf(source, row),
    mapping_id: mapping.id, relation: mapping.relation, confidence: mapping.confidence, rationale: mapping.rationale };
};
/** the keys needed to read a finding's records again (detail.js) */
function refOf(source, r) {
  const keep = { alerts: ['rule_id', 'asset_id'], vulnerabilities: ['scope', 'package', 'asset_id'], config: ['check_id', 'asset_id', 'cluster'], ports: ['proto', 'port', 'asset_id'], agent_health: ['kind', 'asset_id'], ueba: ['finding_id', 'asset_id'] }[source] || [];
  return Object.fromEntries(keep.map((k) => [k, r[k]]));
}

/** incidents take their categories from member alerts that are themselves mapped: always inferred, never above the member's confidence */
async function incidentEvidence(p, ruleCategories, asset, ctx, add) {
  const rules = [...ruleCategories.keys()]; if (!rules.length) return [];
  const rows = await q(`SELECT m.incident_id AS incident_id, m.rule_id AS rule_id, count() AS n, groupUniqArray(20)((m.asset_id, m.hostname)) AS member_hosts, groupUniqArray(10)(m.user) AS users, groupUniqArray(10)(m.src_ip) AS srcs,
      any(i.title) AS incident_title, any(i.severity) AS sev, any(s.st) AS state, toString(any(i.first_ts)) AS first_at, toString(any(i.last_ts)) AS last_at
    FROM (SELECT * FROM siem.incident_members FINAL WHERE rule_id IN {rules:Array(String)}) AS m
    INNER JOIN (SELECT * FROM siem.incidents FINAL WHERE merged_into = '' AND last_ts >= {a:DateTime64(3)} AND last_ts <= {b:DateTime64(3)}) AS i ON i.incident_id = m.incident_id
    LEFT JOIN (SELECT incident_id, argMax(new_status, ts) AS st FROM siem.incident_actions WHERE new_status != '' GROUP BY incident_id) AS s ON s.incident_id = m.incident_id
    ${asset ? 'WHERE m.asset_id = {asset:String}' : ''} GROUP BY m.incident_id, m.rule_id ORDER BY m.incident_id, m.rule_id LIMIT ${ROW_LIMIT + 1}`, { ...p, rules, ...(asset ? { asset } : {}) });
  const byKey = new Map();
  for (const r of rows.slice(0, ROW_LIMIT)) {
    for (const { category, mapping } of ruleCategories.get(r.rule_id) || []) {
      const key = `${category}|${r.incident_id}`;
      const g = byKey.get(key) || byKey.set(key, { category, r, hosts: new Map(), users: new Set(), sources: new Set(), rules: [], mapping, n: 0 }).get(key);
      for (const [id, name] of r.member_hosts || []) g.hosts.set(id || name, host(ctx, id, name)[0]);
      uniq((r.users || []).map(baseUser)).forEach((u) => g.users.add(u)); uniq(r.srcs).forEach((s) => g.sources.add(s)); g.rules.push(r.rule_id); g.n += Number(r.n);
      if (O.CONFIDENCE.indexOf(mapping.confidence) > O.CONFIDENCE.indexOf(g.mapping.confidence)) g.mapping = mapping;
    }
  }
  for (const [key, g] of byKey) {
    const st = g.r.state || 'new'; const status = st === 'resolved' ? 'resolved' : st === 'dismissed' ? 'false_positive' : 'open';
    add(g.category, { key: `incidents|${key}`, finding_id: O.findingId(g.category, 'incidents', O.IDENTITY.incidents(g.r)), category: g.category, ref: { incident_id: g.r.incident_id },
      triage: status === 'open' ? (['investigating', 'escalated'].includes(st) ? st : 'new') : status, count: g.n, count_label: 'member alerts', source: 'incidents', mapping_id: g.mapping.id, relation: 'inferred', confidence: g.mapping.confidence,
      rationale: `The incident contains alerts that map to this category (${g.mapping.id}). The incident as a whole may be about more than this.`,
      underlying: g.rules.join(', '), title: `Incident ${g.r.incident_id}: ${clip(g.r.incident_title, 150)}`, evidence: `${plural(g.n, 'member alert')} of rule ${uniq(g.rules).slice(0, 6).join(', ')}`,
      severity: M.SEVERITIES.includes(g.r.sev) ? g.r.sev : 'medium', status, status_text: st, open: status === 'open', hosts: [...g.hosts.values()].filter(Boolean), first_ts: iso(g.r.first_at), last_ts: iso(g.r.last_at),
      users: [...g.users], sources: [...g.sources], links: [{ label: 'Incident', href: LINK.incident(g.r.incident_id) }] });
  }
  return rows.length > ROW_LIMIT ? ['partial'] : [];
}

// sources that show the latest stored state: past this age the state is called stale (hours)
const STATE_STALE_H = { vulnerabilities: 48, ports: 6, agent_health: 24 };
const markStale = (item, now) => { const limit = STATE_STALE_H[item.source]; if (!limit) return item; const at = Date.parse(item.observed_ts || item.last_ts || ''); const silent = item.source === 'agent_health' && item.underlying === 'no data for 24 hours';
  return { ...item, stale: !silent && Number.isFinite(at) && now - at > limit * 3600000 }; };

/** -> everything for one time range and (optionally) one host */
async function compute(range, asset = '', now = Date.now()) {
  const w = recCollect.windowOf(range, now); const p = { a: ch.ts(new Date(w.from_ms)), b: ch.ts(new Date(w.to_ms)) };
  const sourceState = {}; const coverage = []; const notes = [];
  let assetRows = null;
  try { assetRows = await q('SELECT asset_id, anyLast(hostname) AS hostname, anyLast(ips) AS ips FROM siem.assets GROUP BY asset_id LIMIT 5000'); }
  catch (e) { notes.push(`The host list could not be read (${reasonFor(e)}), so some hosts are shown by their id.`); }
  let attributes = new Map(); try { attributes = (await attrs.all()).map; } catch { /* criticality is optional */ }
  const ctx = { assets: new Map((assetRows || []).map((a) => [a.asset_id, a])), attributes };

  const telemetry = await readTelemetry(p, asset, now);
  const categories = O.CATALOG.edition.categories;
  const byCategory = new Map(categories.map((c) => [c.id, []]));
  const add = (category, item) => byCategory.get(category).push(markStale(item, now));
  const unmapped = []; const ruleCategories = new Map();
  const cover = (key, state, detail) => { sourceState[key] = state; coverage.push({ key, label: O.SOURCE_LABEL[key], state, detail }); };

  for (const [source, read] of Object.entries(SOURCES)) {
    const only = asset && !['ports', 'agent_health'].includes(source) ? ' AND asset_id = {asset:String}' : '';
    try {
      let rows = await read(asset ? { ...p, asset } : p, only, asset);
      const partial = rows.length > ROW_LIMIT; if (partial) rows = rows.slice(0, ROW_LIMIT);
      for (const r of rows) {
        const shaped = SHAPE[source](r, ctx, w.range); const hits = O.mappingsFor(source, shaped.raw);
        if (!hits.length) { const { raw, ...rest } = shaped; unmapped.push({ ...rest, source, relation: 'unmapped', confidence: '', mapping_id: '', rationale: O.unmappedReason(source, raw) }); continue; }
        for (const hit of hits) add(hit.category, mapped(shaped, source, hit.mapping, r));
        if (source === 'alerts' && shaped.status !== 'false_positive') { const list = ruleCategories.get(r.rule_id) || ruleCategories.set(r.rule_id, []).get(r.rule_id); for (const hit of hits) if (!list.some((x) => x.category === hit.category)) list.push(hit); }
      }
      cover(source, partial ? 'partial' : 'ok', partial ? `Only the first ${ROW_LIMIT} groups, highest severity first, were read. Choose a shorter time range or one host.` : `${plural(rows.length, 'record group')} read.`);
    } catch (e) { console.error(`owasp: ${source} failed:`, String(e.message).slice(0, 300)); cover(source, 'unavailable', `Not checked, because ${reasonFor(e)}.`); }
  }
  // incidents are found through mapped alerts: if alerts could not be read, incidents were not searched
  if (sourceState.alerts === 'unavailable') cover('incidents', 'unavailable', 'Not checked, because alerts could not be read.');
  else {
    try { const flags = await incidentEvidence(p, ruleCategories, asset, ctx, add); cover('incidents', flags.length || sourceState.alerts === 'partial' ? 'partial' : 'ok', flags.length ? 'Only part of the incidents was read.' : 'Incidents with a mapped member alert were read.'); }
    catch (e) { console.error('owasp: incidents failed:', String(e.message).slice(0, 300)); cover('incidents', 'unavailable', `Not checked, because ${reasonFor(e)}.`); }
  }
  // evidence proves its telemetry arrived, even if the telemetry check itself saw nothing in this window
  for (const items of byCategory.values()) for (const i of items) { const m = O.CATALOG.mappings.find((x) => x.id === i.mapping_id); if (m && i.source !== 'incidents') for (const t of m.telemetry) if (telemetry[t] && telemetry[t].state === 'none' && m.telemetry.length === 1) telemetry[t] = { state: 'receiving', hosts: null }; }

  for (const items of byCategory.values()) items.sort((a, b) => Number(b.open) - Number(a.open) || M.rankSev(a.severity) - M.rankSev(b.severity) || (a.relation === b.relation ? 0 : a.relation === 'direct' ? -1 : 1) || b.last_ts.localeCompare(a.last_ts) || a.key.localeCompare(b.key));
  unmapped.sort((a, b) => M.rankSev(a.severity) - M.rankSev(b.severity) || b.last_ts.localeCompare(a.last_ts));
  return {
    range: w.range, asset, window: { from: new Date(w.from_ms).toISOString(), to: new Date(w.to_ms).toISOString() }, generated: new Date(now).toISOString(), ctx, p,
    byCategory, unmapped, telemetry, sourceState, coverage, notes, hostList: (assetRows || []).map((a) => ({ id: a.asset_id, name: a.hostname || a.asset_id })).sort((a, b) => a.name.localeCompare(b.name)),
  };
}

/** the known and possible blast radius of one category's open evidence, worked out the same way as on the Recommendations page */
async function blastOf(data, items) {
  const { blastRadius } = require('../recommend/blast');
  const known = { hosts: M.bag(), users: M.bag(), sources: M.bag(), services: M.bag(), assets: M.bag() };
  for (const i of items.filter((x) => x.open)) {
    for (const h of i.hosts) if (h.id) known.hosts.add(h.id, h.name, 'Named in matching evidence');
    else known.assets.add(h.name, h.name, 'Named in matching evidence');
    for (const u of i.users) known.users.add(u, u, 'Named in matching evidence');
    for (const s of i.sources) known.sources.add(s, s, 'Source address in matching evidence');
  }
  if (!known.hosts.size && !known.users.size && !known.sources.size && !known.assets.size) return null;
  const rec = { known, unknown: [] }; const p = data.p;
  let listeners = null; try { listeners = await ports.listeners({}); } catch { /* services stay unknown */ }
  const links = await recCollect.relationships([rec], data.ctx, p, listeners, (c) => `${c} >= {a:DateTime64(3)} AND ${c} <= {b:DateTime64(3)}`, () => {});
  return blastRadius(rec, data.ctx, links);
}

const cache = new Map(); const TTL_MS = 60000;
async function get(range, asset, fresh = false) {
  const key = [recCollect.windowOf(range).range, asset].join('|'); const hit = cache.get(key);
  if (!fresh && hit && Date.now() - hit.at < TTL_MS) return hit.value;
  if (cache.size > 40) cache.clear();
  const value = compute(range, asset); cache.set(key, { at: Date.now(), value });
  try { return await value; } catch (e) { cache.delete(key); throw e; }
}
const clearCache = () => cache.clear();

module.exports = { compute, get, clearCache, blastOf, readTelemetry, ROW_LIMIT };
