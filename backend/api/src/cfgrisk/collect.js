'use strict';
// Server Configuration Risk: reading the stored evidence. Read-only. Each source reports whether it could be read; a source that fails is NOT treated as "no findings"
// (the model gets `readable: false` and says so). Everything is reused from the features that already own the data: configuration findings, listening ports and their policy,
// vulnerability findings, the agent's heartbeat, and asset attributes.
const ch = require('../ch');
const attrs = require('../assetattrs');
const F = require('../configcheck/findings');
const PI = require('../portinfo');
const ports = require('../routes/ports').helpers;
const { VULN_CTE } = require('../routes/intel');
const model = require('./model');

const log = (what, e) => console.error(`config-risk: ${what}:`, String((e && e.message) || e).slice(0, 220));

async function read({ demo = '' } = {}, now = Date.now()) {
  const notes = []; const soft = async (what, fn) => { try { return { ok: true, v: await fn() }; } catch (e) { log(what, e); notes.push(`${what} could not be read, so nothing is concluded from it.`); return { ok: false, v: null }; } };
  const synth = demo === 'hide' ? 'AND synthetic = 0' : demo === 'only' ? 'AND synthetic = 1' : '';
  const hosts = await ch.query(`SELECT asset_id, anyLast(hostname) AS hostname, anyLastIf(os_name, os_name != '') AS os_name, anyLastIf(os_version, os_version != '') AS os_version, max(synthetic) AS any_synthetic FROM siem.assets WHERE kind = 'host' ${synth} GROUP BY asset_id LIMIT 5000`);        // not aliased "synthetic": ClickHouse would then read the WHERE's column as the aggregate (Code 184)
  const [at, cfg, lst, vuln, sw, ag] = await Promise.all([
    soft('Asset attributes', () => attrs.all()),
    soft('Configuration scan results', () => F.load(now)),
    soft('Listening ports', async () => ({ raw: await ports.listeners({}), approved: await ports.approvedPorts().catch(() => []) })),
    soft('Vulnerability findings', () => ch.query(`${VULN_CTE} SELECT finding_id, asset_id, cve_id, severity, cvss, package, installed, fixed_version, exploit_known, patch_available, scope, toString(last_seen) AS last_seen, status AS manual_status FROM f WHERE scope = 'host' AND status IN ('open', 'in_progress', 'acknowledged') LIMIT 100000`)),
    soft('Software inventory times', () => ch.query('SELECT asset_id, toString(max(ts)) AS at FROM siem.software_inventory GROUP BY asset_id LIMIT 10000')),
    soft('Agent status (migration 022)', () => ch.query('SELECT asset_id, has_tls, tls_enabled, has_collectors, collectors, toString(reported_ts) AS reported_at FROM siem.agent_status FINAL LIMIT 10000')),
  ]);
  if (at.ok && !at.v.available) notes.push('Asset criticality and environment are not set up (migration 020): hosts are scored without a criticality factor.');
  const portRows = lst.ok ? PI.consolidate(lst.v.raw).map((l) => ({ ...l, exposure: ports.exposure(l.ip), ...ports.assess(l, lst.v.approved) })) : [];
  const server = cfg.ok ? cfg.v.server : [];
  if (cfg.ok) for (const n of cfg.v.notes) notes.push(n);
  const maxBy = (rows, f) => { const m = new Map(); for (const r of rows) { const t = String(f(r)); if (!m.has(r.asset_id) || t > m.get(r.asset_id)) m.set(r.asset_id, t); } return m; };
  const ctx = {
    hosts: hosts.map(({ any_synthetic, ...h }) => ({ ...h, synthetic: Number(any_synthetic || 0) })), attrs: at.ok ? at.v.map : new Map(),
    configFindings: cfg.ok ? cfg.v.findings.filter((f) => f.scope === 'server') : [], configAt: maxBy(server, (r) => r.at), configReadable: cfg.ok,
    portRows, portAt: maxBy(portRows, (l) => l.ts), portsReadable: lst.ok,
    vulnRows: vuln.ok ? vuln.v : [], softwareAt: sw.ok ? new Map(sw.v.map((r) => [r.asset_id, r.at])) : new Map(), vulnReadable: vuln.ok && sw.ok,
    agents: ag.ok ? new Map(ag.v.map((r) => [r.asset_id, { ...r, collectors: r.collectors || [] }])) : new Map(), agentsReadable: ag.ok,
  };
  const out = model.assemble(ctx, now);
  out.notes = notes; out.generated = new Date(now).toISOString();
  out.sources = { config: cfg.ok, ports: lst.ok, vulnerabilities: vuln.ok && sw.ok, agents: ag.ok, attributes: at.ok && at.v.available };
  return out;
}
module.exports = { read };
