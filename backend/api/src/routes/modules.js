'use strict';
// Wazuh-style module pages built from stored data: MITRE ATT&CK, regulatory compliance, configuration assessment, malware detection,
// IT hygiene (fleet-wide software / processes) and the Rules / Decoders catalog (read from the vendored Wazuh ruleset).
const fs = require('fs');
const path = require('path');
const ch = require('../ch');
const { where, page, timeRange } = require('../filters');
const pkgvuln = require('../pkgvuln');
const { aliasesOf, distroKey } = require('../vercmp');
const fstat = require('../feedstatus');
const STALE_CVE_DAYS = parseFloat(process.env.FEED_CVE_STALE_DAYS || '3') || 3, STALE_INDEX_DAYS = parseFloat(process.env.FEED_INDEX_STALE_DAYS || '14') || 14;
// the hard limit: data older than this no longer supports a "no known CVEs" verdict (0 disables); FEED_*_STALE_DAYS above is only the warning
const MAXAGE_CVE_DAYS = Number.isFinite(parseFloat(process.env.FEED_CVE_MAX_AGE_DAYS)) ? parseFloat(process.env.FEED_CVE_MAX_AGE_DAYS) : 14, MAXAGE_INDEX_DAYS = Number.isFinite(parseFloat(process.env.FEED_INDEX_MAX_AGE_DAYS)) ? parseFloat(process.env.FEED_INDEX_MAX_AGE_DAYS) : 60;
const RUNNING_MAX_MIN = Math.max(5, parseInt(process.env.FEEDS_RUNNING_MAX_MIN || '120', 10) || 120);
const REQUIRED = { cve_feed: ['ecosystem', 'distro'], package_latest: ['package', 'latest_version', 'fetched'], feed_imports: ['feed', 'status', 'finished'] };
const { VULN_CTE } = require('./intel');
const STALE_HOURS = Math.max(1, parseInt(process.env.INVENTORY_STALE_HOURS || '24', 10) || 24);
const msOf = (t) => { const x = Date.parse(String(t || '').replace(' ', 'T') + 'Z'); return Number.isFinite(x) && x > 0 ? x : null; };

const RULESET = process.env.WAZUH_RULESET_DIR || '/srv/ruleset/wazuh-4.14';
const MITRE_FILE = process.env.MITRE_MAP || '/srv/ruleset/mitre_map.json';
let MITRE = {}; try { MITRE = JSON.parse(fs.readFileSync(MITRE_FILE, 'utf8')); } catch { /* names optional */ }
const tacticName = (t) => String(t).replace(/-/g, ' ').replace(/\b\w/g, (m) => m.toUpperCase());

// ---- rules / decoders catalog (parsed once at start)
let RULES = null, DECODERS = null;
function loadCatalog() {
  RULES = []; DECODERS = [];
  // The rules folder may be absent after the AI-only cutover (it is archived, not deleted): that must not hide the decoder catalog.
  try {
    const dir = path.join(RULESET, 'rules');
    if (!fs.existsSync(dir)) console.warn('no Wazuh rules directory at ' + dir + ' (rules disabled/archived): the rules catalog is empty');
    for (const f of (fs.existsSync(dir) ? fs.readdirSync(dir) : []).filter((x) => x.endsWith('.xml')).sort()) {
      const xml = fs.readFileSync(path.join(dir, f), 'utf8').replace(/<!--[\s\S]*?-->/g, '');
      const groups = []; const gre = /<group\s+name="([^"]*)"\s*>/g; let m; while ((m = gre.exec(xml))) groups.push({ at: m.index, name: m[1] });
      const re = /<rule\s+id="(\d+)"\s+level="(\d+)"([^>]*)>([\s\S]*?)<\/rule>/g;
      while ((m = re.exec(xml))) {
        const body = m[4]; const outer = groups.filter((g) => g.at < m.index).pop(); const own = (/<group>([^<]*)<\/group>/.exec(body) || [])[1] || '';
        const g = [...(outer ? outer.name.split(',') : []), ...own.split(',')].map((x) => x.trim()).filter(Boolean);
        RULES.push({ id: m[1], level: Number(m[2]), description: ((/<description>([\s\S]*?)<\/description>/.exec(body) || [])[1] || '').trim().replace(/\s+/g, ' '), groups: [...new Set(g)], mitre: [...body.matchAll(/<id>(T\d+(?:\.\d+)?)<\/id>/g)].map((x) => x[1]),
          noalert: /noalert="1"/.test(m[3]), file: f, parent: (/<if_sid>([^<]*)<\/if_sid>/.exec(body) || [])[1] || '', correlation: /if_matched_(sid|group)/.test(body), frequency: Number((/frequency="(\d+)"/.exec(m[3]) || [])[1] || 0), timeframe: Number((/timeframe="(\d+)"/.exec(m[3]) || [])[1] || 0) });
      }
    }
  } catch (e) { console.error('rules catalog unavailable:', e.message); }
  try {
    const ddir = path.join(RULESET, 'decoders');
    for (const f of fs.readdirSync(ddir).filter((x) => x.endsWith('.xml')).sort()) {
      const xml = fs.readFileSync(path.join(ddir, f), 'utf8').replace(/<!--[\s\S]*?-->/g, '');
      for (const m of xml.matchAll(/<decoder\s+name="([^"]+)"[^>]*>([\s\S]*?)<\/decoder>/g)) DECODERS.push({ name: m[1], parent: (/<parent>([^<]*)<\/parent>/.exec(m[2]) || [])[1] || '', program: (/<program_name>([^<]*)<\/program_name>/.exec(m[2]) || [])[1] || '', prematch: ((/<prematch[^>]*>([^<]*)<\/prematch>/.exec(m[2]) || [])[1] || '').slice(0, 160), fields: ((/<order>([^<]*)<\/order>/.exec(m[2]) || [])[1] || ''), file: f });
    }
  } catch (e) { console.error('ruleset catalog unavailable:', e.message); }
}
loadCatalog();

/** the parsed Wazuh rules, for the ATT&CK coverage view (routes/attack.js) */
const wazuhRules = () => RULES || [];

module.exports = (app, h) => {
  const demo = (req, c = 'synthetic') => (req.query.demo === 'hide' ? `AND ${c} = 0` : req.query.demo === 'only' ? `AND ${c} = 1` : '');
  const rng = (c) => `${c} >= {t_from:DateTime64(3)} AND ${c} <= {t_to:DateTime64(3)}`;
  const assetCond = (req, p) => { if (!req.query.asset) return ''; p.f_asset = String(req.query.asset).slice(0, 200); return 'AND asset_id = {f_asset:String}'; };

  // ---------------- MITRE ATT&CK
  app.get('/mitre', ...h('read', async (req) => {
    const t = timeRange(req); const p = { ...t.params }; const ac = assetCond(req, p);
    const [tech, tac, trend, hosts] = await Promise.all([
      ch.query(`SELECT arrayJoin(mitre_ids) AS id, count() AS n, uniqExact(asset_id) AS hosts, max(ts) AS last, argMax(rule_id, level) AS top_rule, max(level) AS lvl FROM siem.alerts WHERE ${rng('ts')} ${ac} ${demo(req)} GROUP BY id ORDER BY n DESC LIMIT 200`, p),
      ch.query(`SELECT arrayJoin(mitre_tactics) AS k, count() AS n, uniqExact(asset_id) AS hosts FROM siem.alerts WHERE ${rng('ts')} ${ac} ${demo(req)} GROUP BY k ORDER BY n DESC`, p),
      ch.query(`SELECT toStartOfInterval(ts, INTERVAL {b:UInt32} SECOND) AS t, arrayJoin(mitre_tactics) AS band, count() AS n FROM siem.alerts WHERE ${rng('ts')} ${ac} ${demo(req)} GROUP BY t, band ORDER BY t`, { ...p, b: t.bucket }),
      ch.query(`SELECT asset_id AS k, any(hostname) AS label, count() AS n, uniqExact(arrayJoin(mitre_ids)) AS techniques FROM siem.alerts WHERE ${rng('ts')} ${ac} ${demo(req)} AND notEmpty(mitre_ids) GROUP BY k ORDER BY n DESC LIMIT 10`, p)]);
    const techniques = tech.map((x) => { const m = MITRE[x.id] || {}; return { ...x, n: Number(x.n), hosts: Number(x.hosts), level: Number(x.lvl), name: m.name || '', tactics: (m.tactics || []).map(tacticName) }; });
    const matrix = {}; techniques.forEach((x) => (x.tactics.length ? x.tactics : ['Unmapped']).forEach((tc) => { (matrix[tc] ||= []).push(x); }));
    return { range: t, tactics: tac, techniques, matrix, trend, hosts, kpis: { alerts: techniques.reduce((a, x) => a + x.n, 0), techniques: techniques.length, tactics: tac.length } };
  }));

  // ---------------- regulatory compliance
  const FW = { pci_dss: ['PCI DSS', 'pci_dss_'], gdpr: ['GDPR', 'gdpr_'], hipaa: ['HIPAA', 'hipaa_'], nist_800_53: ['NIST 800-53', 'nist_800_53_'], tsc: ['TSC', 'tsc_'], gpg13: ['GPG13', 'gpg13_'] };
  app.get('/compliance', ...h('read', async (req) => {
    const fw = Object.prototype.hasOwnProperty.call(FW, req.query.framework) ? req.query.framework : 'pci_dss'; const prefix = FW[fw][1]; const t = timeRange(req); const p = { ...t.params, px: prefix }; const ac = assetCond(req, p);
    const base = `FROM siem.alerts ARRAY JOIN compliance AS req WHERE ${rng('ts')} ${ac} ${demo(req)} AND startsWith(req, {px:String})`;
    const [reqs, trend, hosts, cov] = await Promise.all([
      ch.query(`SELECT substring(req, length({px:String}) + 1) AS id, count() AS n, uniqExact(asset_id) AS hosts, max(level) AS lvl, max(ts) AS last, argMax(rule_id, level) AS top_rule, argMax(description, level) AS top_desc ${base} GROUP BY id ORDER BY n DESC LIMIT 300`, p),
      ch.query(`SELECT toStartOfInterval(ts, INTERVAL {b:UInt32} SECOND) AS t, 'alerts' AS band, uniqExact(alert_id) AS n ${base} GROUP BY t ORDER BY t`, { ...p, b: t.bucket }),
      ch.query(`SELECT asset_id AS k, any(hostname) AS label, uniqExact(alert_id) AS n ${base} GROUP BY k ORDER BY n DESC LIMIT 10`, p),
      ch.query(`SELECT uniqExact(alert_id) AS alerts FROM siem.alerts ARRAY JOIN compliance AS req WHERE ${rng('ts')} ${ac} ${demo(req)} AND startsWith(req, {px:String})`, p)]);
    return { range: t, framework: fw, frameworks: Object.entries(FW).map(([k, v]) => ({ id: k, label: v[0] })), requirements: reqs.map((r) => ({ ...r, n: Number(r.n), hosts: Number(r.hosts), level: Number(r.lvl) })), trend, hosts, kpis: { alerts: Number(cov[0].alerts), requirements: reqs.length } };
  }));

  // ---------------- configuration assessment (container + kubernetes checks)
  app.get('/sca', ...h('read', async (req) => {
    const w = [];
    const p = {}; if (req.query.severity) { p.sev = String(req.query.severity).slice(0, 20); w.push('severity = {sev:String}'); } if (req.query.scope) { p.sc = String(req.query.scope).slice(0, 20); w.push('scope = {sc:String}'); } if (req.query.q) { p.q = String(req.query.q).slice(0, 100); w.push('(positionCaseInsensitive(title, {q:String}) > 0 OR positionCaseInsensitive(check_id, {q:String}) > 0)'); }
    const dem = req.query.demo === 'hide' ? 'AND synthetic = 0' : req.query.demo === 'only' ? 'AND synthetic = 1' : '';
    const latest = `SELECT scope, check_id, resource_kind, resource_name, namespace, cluster, argMax(title, ts) AS title, argMax(severity, ts) AS severity, argMax(remediation, ts) AS remediation, argMax(reference, ts) AS reference, argMax(evidence, ts) AS evidence, max(ts) AS last_ts, max(synthetic) AS synthetic FROM siem.config_risks WHERE 1 ${dem} GROUP BY scope, check_id, resource_kind, resource_name, namespace, cluster`;
    const [checks, sev, scope] = await Promise.all([
      ch.query(`SELECT check_id, any(title) AS ctitle, any(scope) AS cscope, any(severity) AS csev, count() AS resources, any(remediation) AS remediation, any(reference) AS reference, max(last_ts) AS last FROM (${latest}) ${w.length ? 'WHERE ' + w.join(' AND ') : ''} GROUP BY check_id ORDER BY multiIf(csev = 'critical', 0, csev = 'high', 1, csev = 'medium', 2, 3), resources DESC LIMIT 300`, p),
      ch.query(`SELECT severity AS k, count() AS n FROM (${latest}) GROUP BY k`), ch.query(`SELECT scope AS k, count() AS n FROM (${latest}) GROUP BY k`)]);
    return { checks: checks.map((c) => ({ check_id: c.check_id, title: c.ctitle, scope: c.cscope, severity: c.csev, resources: Number(c.resources), remediation: c.remediation, reference: c.reference, last: c.last })), severity: sev, scope: scope.map((s) => ({ ...s, label: s.k === 'k8s' ? 'Kubernetes' : s.k === 'container' ? 'Docker' : s.k === 'server' ? 'Servers' : s.k })) };
  }));
  app.get('/sca/:check', ...h('read', async (req) => ({ rows: await ch.query(`SELECT scope, resource_kind, resource_name, namespace, cluster, asset_id, argMax(evidence, ts) AS evidence, max(ts) AS last FROM siem.config_risks WHERE check_id = {c:String} GROUP BY scope, resource_kind, resource_name, namespace, cluster, asset_id ORDER BY last DESC LIMIT 200`, { c: req.params.check }) })));

  // ---------------- malware detection: what this platform can honestly see (hash IOCs, native process/FIM detections, malware-tagged rules)
  app.get('/malware', ...h('read', async (req) => {
    const t = timeRange(req); const p = { ...t.params }; const ac = assetCond(req, p);
    // A row is a DETECTION SIGNAL, not a verdict: nothing here scans files for malware. `signal` says which mechanism raised it.
    const cond = `(source = 'native' AND (startsWith(rule_id, 'sx-proc') OR startsWith(rule_id, 'sx-fim')) OR hasAny(groups, ['malware', 'rootcheck', 'rootkit', 'virus', 'virustotal', 'yara', 'trojan', 'cryptominer', 'miner']) OR rule_id IN ('sx-ioc-100'))`;
    const signal = `multiIf(rule_id = 'sx-ioc-100', 'hash_ioc', startsWith(rule_id, 'sx-proc'), 'process', startsWith(rule_id, 'sx-fim'), 'fim', 'rule_tag')`;
    const base = `FROM siem.alerts WHERE ${rng('ts')} ${ac} ${demo(req)} AND ${cond}`;
    const [kp, trend, rules, hashes, hashTotals, hosts, rows] = await Promise.all([
      ch.query(`SELECT count() AS alerts, uniqExact(asset_id) AS hosts, uniqExact(rule_id) AS rules, countIf(${signal} = 'hash_ioc') AS s_hash_ioc, countIf(${signal} = 'process') AS s_process, countIf(${signal} = 'fim') AS s_fim, countIf(${signal} = 'rule_tag') AS s_rule_tag ${base}`, p),
      ch.query(`SELECT toStartOfInterval(ts, INTERVAL {b:UInt32} SECOND) AS t, multiIf(level >= 13, 'critical', level >= 10, 'high', level >= 7, 'medium', 'low') AS band, count() AS n ${base} GROUP BY t, band ORDER BY t`, { ...p, b: t.bucket }),
      ch.query(`SELECT rule_id AS k, any(description) AS label, max(level) AS level, any(${signal}) AS signal, count() AS n ${base} GROUP BY k ORDER BY n DESC LIMIT 10`, p),
      ch.query(`SELECT ioc_value, any(feed) AS feed, max(confidence) AS confidence, count() AS matches, uniqExact(asset_id) AS hosts, max(ts) AS last FROM siem.ioc_matches WHERE ${rng('ts')} ${ac} ${demo(req)} AND ioc_type = 'hash' GROUP BY ioc_value ORDER BY last DESC LIMIT 20`, p),
      // what the "Hash matches" tile counts: events whose file hash equals a hash in a loaded threat-intel feed, in the selected range (the table above is capped at 20 indicators)
      ch.query(`SELECT count() AS matches, uniqExact(ioc_value) AS indicators FROM siem.ioc_matches WHERE ${rng('ts')} ${ac} ${demo(req)} AND ioc_type = 'hash'`, p),
      ch.query(`SELECT asset_id AS k, any(hostname) AS label, count() AS n ${base} GROUP BY k ORDER BY n DESC LIMIT 8`, p),
      ch.query(`SELECT alert_id, ts, level, rule_id, description, hostname, asset_id, process, location, source, ${signal} AS signal, groups, mitre_ids, synthetic ${base} ORDER BY ts DESC LIMIT 25`, p)]);
    const ht = hashTotals[0] || {};
    return { range: t, scope: { from: t.from, to: t.to, label: 'selected time range', applies_to: 'every count, chart and table on this page' },
      kpis: { ...kp[0], hash_matches: Number(ht.matches || 0), hash_indicators: Number(ht.indicators || 0) },
      trend, rules: rules.map((r) => ({ ...r, level: Number(r.level) })), hashes, hosts, rows };
  }));

  // ---------------- IT hygiene: fleet-wide software and processes (latest snapshot per asset)
  const latestSnap = (table) => `(asset_id, snapshot_id) IN (SELECT asset_id, argMax(snapshot_id, ts) FROM siem.${table} GROUP BY asset_id)`;
  app.get('/hygiene/software', ...h('read', async (req) => {
    const p = page(req, ['name', 'hosts', 'versions'], 'hosts'); const pr = { lim: p.limit, off: p.offset }; let q = '';
    if (req.query.q) { pr.q = String(req.query.q).slice(0, 100); q = 'AND positionCaseInsensitive(name, {q:String}) > 0'; }
    const base = `FROM siem.software_inventory WHERE ${latestSnap('software_inventory')} ${q}`;
    const [rows, tot] = await Promise.all([ch.query(`SELECT name, uniqExact(version) AS versions, groupUniqArray(3)(version) AS sample, uniqExact(asset_id) AS hosts ${base} GROUP BY name ORDER BY ${p.order}, name LIMIT {lim:UInt32} OFFSET {off:UInt32}`, pr), ch.query(`SELECT uniqExact(name) AS n ${base}`, pr)]);
    return { rows: rows.map((r) => ({ ...r, versions: Number(r.versions), hosts: Number(r.hosts) })), total: Number(tot[0].n), limit: p.limit, offset: p.offset };
  }));
  app.get('/hygiene/processes', ...h('read', async (req) => {
    const p = page(req, ['name', 'hosts', 'count'], 'hosts'); const pr = { lim: p.limit, off: p.offset }; let q = '';
    if (req.query.q) { pr.q = String(req.query.q).slice(0, 100); q = 'AND (positionCaseInsensitive(name, {q:String}) > 0 OR positionCaseInsensitive(exe, {q:String}) > 0 OR positionCaseInsensitive(user, {q:String}) > 0)'; }
    const base = `FROM siem.processes WHERE ${latestSnap('processes')} AND ts > now() - INTERVAL 1 DAY ${q}`;
    const [rows, tot] = await Promise.all([ch.query(`SELECT name, any(exe) AS exe, groupUniqArray(3)(user) AS users, count() AS count, uniqExact(asset_id) AS hosts ${base} GROUP BY name ORDER BY ${p.order}, name LIMIT {lim:UInt32} OFFSET {off:UInt32}`, pr), ch.query(`SELECT uniqExact(name) AS n ${base}`, pr)]);
    return { rows: rows.map((r) => ({ ...r, count: Number(r.count), hosts: Number(r.hosts) })), total: Number(tot[0].n), limit: p.limit, offset: p.offset };
  }));

  // ---------------- one package: where it is installed (per host AND version), what the CVE feed says about each, and how fresh both are
  // health of the automatic importer (feeds-worker): newest heartbeat per instance from siem.feed_scheduler (migration 012)
  async function schedulerHealth(nowMs) {
    try {
      const rows = await ch.query('SELECT instance, argMax(state, hb) AS state, argMax(detail, hb) AS detail, toString(argMax(started, hb)) AS started, toString(max(hb)) AS heartbeat, toString(argMax(next_run, hb)) AS next_run, argMax(enabled, hb) AS enabled, argMax(tick_s, hb) AS tick_s FROM (SELECT instance, state, detail, started, heartbeat AS hb, next_run, enabled, tick_s FROM siem.feed_scheduler WHERE heartbeat > now() - INTERVAL 2 DAY) GROUP BY instance');
      return fstat.schedulerStatus({ rows, schedulerOk: true, nowMs });
    } catch (e) { return fstat.schedulerStatus({ schedulerOk: false, nowMs }); }
  }
  // schema the vulnerability workflow needs beyond migrations 001-009 (mirrors siemcommon.migrate.REQUIRED_OBJECTS)
  async function inspectSchema() {
    const schema = { ok: true, problems: [] };
    try {
      const cols = await ch.query("SELECT table, name FROM system.columns WHERE database = 'siem' AND table IN {t:Array(String)}", { t: Object.keys(REQUIRED) });
      const have = {}; cols.forEach((c) => (have[c.table] ||= new Set()).add(c.name));
      for (const [t, cs] of Object.entries(REQUIRED)) { if (!have[t]) schema.problems.push(`table siem.${t} is missing (migration ${t === 'feed_imports' ? '011' : '010'})`); else for (const c of cs) if (!have[t].has(c)) schema.problems.push(`column siem.${t}.${c} is missing (migration 010)`); }
      schema.ok = !schema.problems.length;
    } catch (e) { return { ok: false, problems: ['the schema could not be inspected: ' + String(e.message).slice(0, 120)], unknown: true }; }
    return schema;
  }
  // GET /vuln/feeds : schema, stored row counts and the last attempt / last success of every feed (the console's answer to `feedctl.py status`)
  app.get('/vuln/feeds', ...h('read', async () => {
    const schema = await inspectSchema(); const nowMs = Date.now();
    const count = (t) => ch.query(`SELECT count() AS n FROM siem.${t} FINAL`).then((r) => Number(r[0].n)).catch(() => null);
    const [cves, pkgs, scheduler] = await Promise.all([count('cve_feed'), schema.ok ? count('package_latest') : null, schedulerHealth(nowMs)]);
    let feeds = [];
    if (schema.ok) {
      const rows = await ch.query('SELECT feed, kind, status, started, finished, source, source_ref, records, skipped, errors, feed_version, toString(feed_timestamp) AS feed_timestamp, message FROM siem.feed_imports ORDER BY finished DESC LIMIT 500').catch(() => []);
      feeds = [...new Set(rows.map((r) => r.feed))].map((f) => { const mine = rows.filter((r) => r.feed === f); const kind = mine[0].kind; return { feed: f, kind, ...fstat.feedStatus({ imports: mine, total: kind === 'cve' ? cves : pkgs, schemaOk: true, nowMs, staleDays: kind === 'cve' ? STALE_CVE_DAYS : STALE_INDEX_DAYS, maxAgeDays: kind === 'cve' ? MAXAGE_CVE_DAYS : MAXAGE_INDEX_DAYS, runningMaxMin: RUNNING_MAX_MIN }) }; });
    }
    return { schema, scheduler, counts: { cve_feed: cves, package_latest: pkgs }, feeds, stale_after_days: { cve: STALE_CVE_DAYS, package_index: STALE_INDEX_DAYS }, max_age_days: { cve: MAXAGE_CVE_DAYS, package_index: MAXAGE_INDEX_DAYS } };
  }));
  const latestSummary = (hs, meta) => { const ok = hs.filter((x) => x.latest.available); if (!ok.length) return { ...pkgvuln.latestVersionInfo(), index: meta.state === 'available' ? { newest: meta.newest } : null, reason: meta.state === 'available' ? 'The imported package index does not give a latest version for any installed copy (see each host row for the reason).' : (meta.reason || pkgvuln.latestVersionInfo().reason) };
    return { available: true, sources: [...new Set(ok.map((x) => `${x.latest.source_ref} (fetched ${x.latest.fetched})`))] }; };
  // GET /hygiene/package?name=<package>[&asset=<asset id>][&version=<installed version>]
  app.get('/hygiene/package', ...h('read', async (req) => {
    const pr = pkgvuln.parseParams(req.query); if (pr.error) return { __status: 400, error: pr.error };
    const n = pr.name.toLowerCase(); const nowMs = Date.now();
    const p = { n }; let ac = ''; if (pr.asset) { p.a = pr.asset; ac = 'AND asset_id = {a:String}'; }
    const invRows = await ch.query(`SELECT asset_id, version, arch, any(source) AS source, max(ts) AS scan_ts FROM siem.software_inventory
      WHERE (asset_id, snapshot_id) IN (SELECT asset_id, argMax(snapshot_id, ts) FROM siem.software_inventory GROUP BY asset_id) AND lower(name) = {n:String} ${ac}
      GROUP BY asset_id, version, arch ORDER BY asset_id, version, arch LIMIT 1000`, p);
    const ids = [...new Set(invRows.map((r) => r.asset_id).concat(pr.asset ? [pr.asset] : []))];
    const [meta, ownScan] = await Promise.all([
      ids.length ? ch.query('SELECT asset_id, anyLast(hostname) AS hostname, anyLast(os_name) AS os_name, anyLast(os_version) AS os_version, max(synthetic) AS synthetic FROM siem.assets WHERE asset_id IN {ids:Array(String)} GROUP BY asset_id', { ids }) : [],
      pr.asset ? ch.query('SELECT max(ts) AS scan_ts, count() AS n FROM siem.software_inventory WHERE asset_id = {a:String}', { a: pr.asset }) : []]);
    const M = Object.fromEntries(meta.map((m) => [m.asset_id, m]));
    // CVE feed: a failure here must not hide the inventory, it is reported as "unavailable".
    // The feed is searched under the package's own name AND its source-package aliases (libssl3 -> openssl); distro columns come from migration 010 and may not exist yet.
    const names = aliasesOf(pr.name);
    let feed = { state: 'unavailable', reason: 'the CVE feed could not be read', total: 0, packages: 0, newest: null, sources: [] }; let adv = [];
    const advCols = 'cve_id, package, version_start, version_end, fixed_version, cvss, severity, exploit_known, published, source, description, refs, updated';
    const advQuery = (extra) => ch.query(`SELECT ${advCols}${extra} FROM siem.cve_feed FINAL WHERE lower(package) IN {names:Array(String)} ORDER BY cvss DESC, cve_id LIMIT 500`, { names });
    try {
      const [fm, rows] = await Promise.all([
        ch.query('SELECT count() AS total, uniqExact(package) AS packages, max(updated) AS newest, groupUniqArray(source) AS sources FROM siem.cve_feed FINAL'),
        advQuery(', ecosystem, distro').catch((e) => { if (!/ecosystem|distro/i.test(String(e.message))) throw e; return advQuery(''); })]);
      const m = fm[0] || {}; const total = Number(m.total || 0);
      feed = total ? { state: 'available', total, packages: Number(m.packages || 0), newest: m.newest || null, sources: m.sources || [] }
        : { state: 'unavailable', reason: 'the CVE feed is empty (nothing has been loaded into siem.cve_feed)', total: 0, packages: 0, newest: null, sources: [] };
      adv = rows.map((r) => ({ ...r, ecosystem: r.ecosystem || '', distro: r.distro || '', cvss: Number(r.cvss), exploit_known: Number(r.exploit_known), links: pkgvuln.advisoryLinks(r) }));
    } catch (e) { console.error(`[${req.id}] cve_feed read: ${String(e.message).slice(0, 160)}`); }
    feed.demo = (feed.sources || []).some((x) => /demo/i.test(String(x)));
    feed.distro_advisories = adv.filter((a) => a.ecosystem).length;
    // latest AVAILABLE version: only from an imported package index (siem.package_latest), with its source and fetch time
    let lmeta = { state: 'unavailable', reason: 'no package index has been imported (run feedctl.py refresh, see docs/vulnerability-feed.md)', newest: null }; let lrows = [];
    try {
      const [lm, lr] = await Promise.all([ch.query('SELECT count() AS total, max(fetched) AS newest FROM siem.package_latest'),
        ch.query('SELECT ecosystem, distro, package, latest_version, source, source_ref, toString(fetched) AS fetched FROM siem.package_latest FINAL WHERE lower(package) = {n:String}', { n })]);
      if (Number((lm[0] || {}).total || 0)) { lmeta = { state: 'available', newest: lm[0].newest }; lrows = lr; }
    } catch (e) { lmeta = { state: 'unavailable', reason: 'the package-index store is not available (apply migrations 010 and 011)', newest: null }; }
    let findings = null;
    try {
      findings = await ch.query(`${VULN_CTE} SELECT finding_id, cve_id, severity, cvss, installed, fixed_version, asset_id, hostname, status, first_seen, last_seen
        FROM f WHERE scope = 'host' AND lower(package) = {n:String} ${ac} ORDER BY cvss DESC, cve_id LIMIT 300`, p);
    } catch (e) { console.error(`[${req.id}] findings read: ${String(e.message).slice(0, 160)}`); }
    // ---- schema and import status (what the CVE feed / package-index data is, how fresh, and whether the last import failed)
    const schema = await inspectSchema(); const scheduler = await schedulerHealth(nowMs);
    const hostDistros = [...new Set(invRows.map((r) => { const mm = M[r.asset_id] || {}; return distroKey(mm.os_name, mm.os_version); }).filter(Boolean))];
    const hostSources = [...new Set(invRows.map((r) => r.source).filter((x) => fstat.sourceFeedName(x)))];
    let importRows = [];
    if (schema.ok && (hostDistros.length || hostSources.length)) {
      const feeds = [...hostDistros.flatMap((d) => [fstat.cveFeedName(d), fstat.indexFeedName(d)]), ...hostSources.map((x) => fstat.sourceFeedName(x))].filter(Boolean);
      try { importRows = await ch.query('SELECT feed, kind, status, started, finished, source, source_ref, records, skipped, errors, feed_version, toString(feed_timestamp) AS feed_timestamp, message FROM siem.feed_imports WHERE feed IN {f:Array(String)} ORDER BY finished DESC LIMIT 200', { f: feeds }); } catch (e) { console.error(`[${req.id}] feed_imports read: ${String(e.message).slice(0, 160)}`); }
    }
    const lstat = {}; const cstat = {};
    for (const d of hostDistros) {
      const unsupp = fstat.indexUnsupportedReason(d);
      lstat[d] = unsupp ? { state: 'unsupported', reason: unsupp, last_success: null, last_attempt: null } : fstat.feedStatus({ imports: importRows.filter((x) => x.feed === fstat.indexFeedName(d)), total: lmeta.state === 'available' ? 1 : 0, schemaOk: schema.ok, nowMs, staleDays: STALE_INDEX_DAYS, maxAgeDays: MAXAGE_INDEX_DAYS, runningMaxMin: RUNNING_MAX_MIN });
      cstat[d] = fstat.cveFeedName(d) ? fstat.feedStatus({ imports: importRows.filter((x) => x.feed === fstat.cveFeedName(d)), total: feed.total, schemaOk: schema.ok, nowMs, staleDays: STALE_CVE_DAYS, maxAgeDays: MAXAGE_CVE_DAYS, runningMaxMin: RUNNING_MAX_MIN }) : { state: 'unsupported', reason: `no OSV ecosystem is mapped for ${d}`, last_success: null, last_attempt: null };
    }
    const sstat = {};        // language packages and the OS itself: one feed each, never "unmanaged" (only the importer produces them)
    for (const x of hostSources) sstat[x] = fstat.feedStatus({ imports: importRows.filter((r) => r.feed === fstat.sourceFeedName(x)), total: 0, schemaOk: schema.ok, nowMs, staleDays: STALE_CVE_DAYS, maxAgeDays: MAXAGE_CVE_DAYS, runningMaxMin: RUNNING_MAX_MIN });
    const cveOverall = (hostDistros.length || hostSources.length) ? fstat.worst([...Object.values(cstat), ...Object.values(sstat)]) : fstat.feedStatus({ imports: [], total: feed.total, schemaOk: schema.ok || !schema.problems.some((p) => /cve_feed/.test(p)) , nowMs, staleDays: STALE_CVE_DAYS });
    if (feed.state !== 'available') {         // say WHY nothing is loaded
      const f = Object.values(cstat).find((x) => x.state === 'failed');
      feed.reason = !schema.ok && !schema.unknown ? 'the vulnerability schema is incomplete: ' + schema.problems.join('; ') : f && f.last_attempt ? `the CVE feed is empty and the last import failed: ${f.last_attempt.message}` : (['active', 'running', 'waiting_schema', 'error'].includes(scheduler.state) ? `the CVE feed is empty: nothing has been imported yet; the automatic importer is ${scheduler.state === 'running' ? 'importing now' : scheduler.state === 'active' ? 'running and will import it' : 'not able to import yet: ' + scheduler.message} (docs/vulnerability-feed.md)` : `the CVE feed is empty: nothing has been imported yet and the automatic importer is ${scheduler.state === 'disabled' ? 'switched off' : 'not running'} (see docs/vulnerability-feed.md)`);
    }
    let hosts = invRows.map((r) => ({ asset_id: r.asset_id, hostname: (M[r.asset_id] || {}).hostname || r.asset_id, os_name: (M[r.asset_id] || {}).os_name || '', os_version: (M[r.asset_id] || {}).os_version || '',
      synthetic: Number((M[r.asset_id] || {}).synthetic || 0), version: r.version, arch: r.arch, source: r.source, ecosystem: pkgvuln.ecosystemOf(r.source), scan_ts: msOf(r.scan_ts), scan: r.scan_ts }));
    if (req.query.demo === 'hide') hosts = hosts.filter((x) => !x.synthetic); else if (req.query.demo === 'only') hosts = hosts.filter((x) => x.synthetic);
    const assessed = pkgvuln.assessHosts(hosts, adv, feed, { nowMs, staleHours: STALE_HOURS, name: pr.name, distroStatus: { ...cstat, ...Object.fromEntries(Object.entries(sstat).map(([k, v]) => ['src:' + k, v])) } }).map((x) => ({ ...x, latest: pkgvuln.latestForHost(x, lrows, lmeta, { nowMs, status: lstat }) }));
    // context the caller asked for that the latest inventory does not contain
    let context = null;
    if (pr.asset && !hosts.length) {
      const sc = ownScan[0] || {}; const has = Number(sc.n || 0) > 0;
      const inv = pkgvuln.inventoryState(msOf(sc.scan_ts), nowMs, STALE_HOURS);
      context = { asset_id: pr.asset, hostname: (M[pr.asset] || {}).hostname || pr.asset, reason: has ? 'not_in_latest_inventory' : 'inventory_missing', inventory: has ? inv.state : 'missing', scan: has ? sc.scan_ts : null, age_hours: has ? inv.age_hours : null };
    }
    // whether a stored finding exists for each affected host: the assessment above is computed live from the feed and the inventory, while findings are written by the processor when it handles an inventory snapshot,
    // so an advisory can match here before any finding is recorded. Matching is on the exact advisory id (case-insensitive) and the host; null findings = the findings store could not be read.
    const recorded = findings ? new Map(findings.map((f) => [`${f.asset_id}|${String(f.cve_id).toLowerCase()}`, f.status])) : null;
    const advOut = adv.map((a) => ({ ...a, affects: assessed.filter((x) => x.affecting_keys.includes(`${a.cve_id}|${a.source || ''}`)).map((x) => ({ asset_id: x.asset_id, hostname: x.hostname, version: x.version,
      finding: recorded === null ? 'unknown' : recorded.has(`${x.asset_id}|${String(a.cve_id).toLowerCase()}`) ? 'recorded' : 'not_recorded', finding_status: recorded && recorded.get(`${x.asset_id}|${String(a.cve_id).toLowerCase()}`) || null })) }));
    return { package: pr.name, asset: pr.asset || null, version: pr.version || null, stale_after_hours: STALE_HOURS, now: new Date(nowMs).toISOString(),
      hosts: assessed, context, feed, status: { schema, scheduler, cve: { overall: cveOverall, by_distro: cstat, by_source: sstat }, index: { by_distro: lstat } }, advisories: advOut, findings, latest_version: latestSummary(assessed, lmeta),
      version_note: 'Versions are compared with the host\'s own rules (dpkg for Debian/Ubuntu, rpm for RPM hosts, upstream rules otherwise), the same as the processor. Distro advisories respect backports; upstream-range advisories ignore them (see docs/vulnerability-feed.md).' };
  }));

  // ---------------- decoders catalog (the Rules pages and routes are in routes/rules.js)
  app.get('/decoders', ...h('read', async (req) => {
    const q = String(req.query.q || '').toLowerCase(); const rows = DECODERS.filter((d) => !q || `${d.name} ${d.program} ${d.parent} ${d.prematch}`.toLowerCase().includes(q));
    const lim = Math.min(Math.max(parseInt(req.query.limit || '50', 10) || 50, 1), 200); const off = Math.max(parseInt(req.query.offset || '0', 10) || 0, 0);
    return { rows: rows.slice(off, off + lim), total: rows.length, limit: lim, offset: off };
  }));
};
module.exports.wazuhRules = wazuhRules;
