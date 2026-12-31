'use strict';
// Home overview (Wazuh "Overview" layout): fleet status, findings by severity, MITRE tactics, endpoint security (config risks, IOC/malware, FIM),
// threat hunting (top rules, vulnerable packages), IT hygiene and regulatory-compliance coverage. Everything is read from stored data.
const ch = require('../ch');
const { timeRange, bandExpr } = require('../filters');
const { VULN_CTE } = require('./intel');
const ports = require('./ports').helpers;

module.exports = (app, h) => {
  app.get('/dashboards/home', ...h('read', async (req) => {
    const t = timeRange(req); const p = t.params; const dem = req.query.demo === 'hide' ? 'AND synthetic = 0' : req.query.demo === 'only' ? 'AND synthetic = 1' : '';
    const rng = (c) => `${c} >= {t_from:DateTime64(3)} AND ${c} <= {t_to:DateTime64(3)}`;
    const [fleet, sev, tactics, rules, vsev, pkgs, risks, ioc, fim, hyg, comp, feeds] = await Promise.all([
      ch.query(`SELECT multiIf(ls > now() - INTERVAL 15 MINUTE, 'online', ls > now() - INTERVAL 1 DAY, 'stale', 'offline') AS k, count() AS n FROM (SELECT asset_id, max(last_seen) AS ls, max(synthetic) AS synthetic FROM siem.assets WHERE asset_id != '' GROUP BY asset_id) WHERE 1 ${dem} GROUP BY k`),
      ch.query(`SELECT ${bandExpr('level')} AS k, count() AS n FROM siem.alerts WHERE ${rng('ts')} ${dem} GROUP BY k`, p),
      ch.query(`SELECT arrayJoin(mitre_tactics) AS k, count() AS n FROM siem.alerts WHERE ${rng('ts')} ${dem} GROUP BY k ORDER BY n DESC LIMIT 8`, p),
      ch.query(`SELECT rule_id, any(description) AS description, max(level) AS lvl, count() AS n, uniqExact(asset_id) AS assets FROM siem.alerts WHERE ${rng('ts')} ${dem} GROUP BY rule_id ORDER BY n DESC LIMIT 8`, p),
      ch.query(`${VULN_CTE} SELECT severity AS k, count() AS n FROM f WHERE status != 'resolved' ${dem.replace('synthetic', 'f.synthetic')} GROUP BY k`),
      ch.query(`${VULN_CTE} SELECT package, count() AS n, uniqExact(asset_id) AS assets, max(cvss) AS cvss, countIf(exploit_known = 1) AS exploited FROM f WHERE status != 'resolved' ${dem.replace('synthetic', 'f.synthetic')} GROUP BY package ORDER BY n DESC, cvss DESC LIMIT 6`),
      ch.query(`SELECT scope AS k, severity, count() AS n FROM (SELECT scope, check_id, resource_kind, resource_name, namespace, argMax(severity, ts) AS severity FROM siem.config_risks GROUP BY scope, check_id, resource_kind, resource_name, namespace) GROUP BY k, severity`),
      ch.query(`SELECT ioc_type AS k, count() AS n, uniqExact(ioc_value) AS indicators, max(ts) AS last FROM siem.ioc_matches WHERE ${rng('ts')} ${dem} GROUP BY k`, p),
      ch.query(`SELECT path, count() AS n, uniqExact(asset_id) AS assets, max(ts) AS last FROM siem.fim_events WHERE ${rng('ts')} AND is_baseline = 0 ${dem} GROUP BY path ORDER BY n DESC LIMIT 6`, p),
      ch.query(`SELECT (SELECT uniqExact(asset_id) FROM siem.assets WHERE asset_id != '') AS hosts,
        (SELECT uniqExact(name) FROM siem.software_inventory WHERE (asset_id, snapshot_id) IN (SELECT asset_id, argMax(snapshot_id, ts) FROM siem.software_inventory GROUP BY asset_id)) AS packages,
        (SELECT count() FROM siem.processes WHERE (asset_id, snapshot_id) IN (SELECT asset_id, argMax(snapshot_id, ts) FROM siem.processes WHERE ts > now() - INTERVAL 1 DAY GROUP BY asset_id)) AS processes,
        (SELECT count() FROM siem.containers FINAL) AS containers`),
      ch.query(`SELECT arrayJoin(arrayDistinct(arrayMap(x -> multiIf(startsWith(x, 'pci_dss'), 'PCI DSS', startsWith(x, 'gdpr'), 'GDPR', startsWith(x, 'hipaa'), 'HIPAA', startsWith(x, 'nist'), 'NIST 800-53', startsWith(x, 'tsc'), 'TSC', 'other'), compliance))) AS k, count() AS n
        FROM siem.alerts WHERE ${rng('ts')} ${dem} GROUP BY k HAVING k != 'other' ORDER BY n DESC`, p),
      ch.query(`SELECT feed, count() AS indicators, max(feed_ts) AS newest, dateDiff('day', max(feed_ts), now()) AS age_days FROM siem.ioc_feed FINAL GROUP BY feed`),
    ]);
    const lst = await ports.listeners({ demo: req.query.demo }); const approved = await ports.approvedPorts();
    const svc = {}; let risky = 0; lst.forEach((l) => { const a = ports.assess(l, approved); if (ports.exposure(l.ip) === 'localhost') return; const key = `${l.port}/${l.proto.replace(/6$/, '')}`; (svc[key] ||= { port: l.port, proto: l.proto.replace(/6$/, ''), service: a.service, verdict: a.verdict, hosts: new Set() }).hosts.add(l.asset_id); if (a.verdict === 'risky') risky++; });
    const services = Object.values(svc).map((s) => ({ ...s, hosts: s.hosts.size })).sort((a, b) => b.hosts - a.hosts).slice(0, 6);
    const rs = (scope) => Object.fromEntries(risks.filter((r) => r.k === scope).map((r) => [r.severity, Number(r.n)]));
    return { range: t, fleet, severity: sev, tactics, rules: rules.map((r) => ({ ...r, level: Number(r.lvl) })), vulnerabilities: vsev, packages: pkgs, configRisks: { container: rs('container'), kubernetes: rs('k8s') }, ioc, fim, hygiene: hyg[0], compliance: comp, feeds, services, risky_listeners: risky };
  }));
};
