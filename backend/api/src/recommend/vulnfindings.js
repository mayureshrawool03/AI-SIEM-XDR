'use strict';
// Recommendations for a vulnerable package: the individual findings behind it (one per host and vulnerability), with exposure evidence, so an analyst can open the
// guided remediation of each (docs/guided-remediation.md). Nothing here is produced by a model, and nothing here decides severity or status: rows restate stored records.
//   exposure: 'listening'  a process with the package's name is listening on this host (name match only; firewalls are not known)
//             'no_match'   the host sent a listener snapshot in the last 24 hours and no process has the package's name
//             'unknown'    no listener snapshot for this host, or the listener data could not be read, or the finding is about an image
const M = require('./model');

const OPEN = ['open', 'in_progress', 'acknowledged'];
const EXPOSURE_TEXT = {
  listening: 'A process with the package name is listening (match by name only; reachability through firewalls is not known).',
  no_match: 'No listening process has the package name in the latest snapshot. This does not show the component is unused or unreachable.',
  unknown: 'Exposure is unknown: no listener snapshot in the last 24 hours, the data could not be read, or the finding is about a container image.',
};

/** listeners: rows of ports.listeners() or null when unreadable -> the exposure of one package on one host */
function exposureOf(pkg, assetId, scope, listeners) {
  if (scope === 'image' || !Array.isArray(listeners)) return { state: 'unknown', ports: [], text: EXPOSURE_TEXT.unknown };
  const onHost = listeners.filter((l) => l.asset_id === assetId);
  if (!onHost.length) return { state: 'unknown', ports: [], text: EXPOSURE_TEXT.unknown };
  const mine = onHost.filter((l) => String(l.process || '').toLowerCase() === String(pkg).toLowerCase());
  if (!mine.length) return { state: 'no_match', ports: [], text: EXPOSURE_TEXT.no_match };
  return { state: 'listening', ports: [...new Set(mine.map((l) => `${l.port}/${String(l.proto || 'tcp').replace(/6$/, '')}`))].slice(0, 6), text: EXPOSURE_TEXT.listening };
}
/** the exposure of the whole recommendation: the strongest evidence on any of its hosts */
function exposureSummary(states) {
  if (states.includes('listening')) return 'listening';
  if (states.includes('no_match')) return 'no_match';
  return 'unknown';
}

/** one stored finding row -> what the table shows. `attrs` maps asset_id -> { criticality, environment } */
function shape(r, listeners, attrs = new Map(), now = Date.now()) {
  const a = attrs.get(r.asset_id) || {};
  const exposure = exposureOf(r.package, r.asset_id, r.scope, listeners);
  const seen = M.dbMs(r.last_seen);
  return {
    finding_id: r.finding_id, cve_id: r.cve_id, severity: M.SEVERITIES.includes(r.severity) ? r.severity : 'medium', cvss: Number(r.cvss) > 0 ? Number(r.cvss) : null,
    status: r.status, exploit_known: Number(r.exploit_known) === 1, asset_id: r.asset_id, host: M.clip(r.hostname || r.asset_id, 120), component: M.clip(r.package, 120),
    installed: M.clip(r.installed, 80), fixed_version: r.fixed_version ? M.clip(r.fixed_version, 80) : '', image: r.image ? M.clip(r.image, 160) : '',
    first_seen: M.iso(r.first_seen), last_seen: M.iso(r.last_seen), age_hours: seen === null ? null : Math.max(0, Math.round((now - seen) / 360000) / 10),
    criticality: a.criticality || '', environment: a.environment || '', exposure,
    guide: `#/remediation?id=${encodeURIComponent(r.finding_id)}`,
  };
}
const RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const order = (a, b) => Number(b.exploit_known) - Number(a.exploit_known) || (RANK[a.severity] ?? 4) - (RANK[b.severity] ?? 4) || a.host.localeCompare(b.host) || a.cve_id.localeCompare(b.cve_id);

/** the recommendation key is "<scope>|<package>". -> { rows, total, limited } ; throws when findings cannot be read */
async function read(key, ch, { listeners = null, attrs = new Map(), now = Date.now(), limit = 200 } = {}) {
  const i = String(key).indexOf('|'); const scope = String(key).slice(0, i); const pkg = String(key).slice(i + 1);
  if (i < 0 || !['host', 'image'].includes(scope) || !pkg) return { rows: [], total: 0, limited: false };
  const { VULN_CTE } = require('../routes/intel');
  const rows = await ch.query(`${VULN_CTE} SELECT * FROM f WHERE package = {p:String} AND scope = {s:String} AND status IN {st:Array(String)} ORDER BY exploit_known DESC, indexOf(['low','medium','high','critical'], severity) DESC, hostname, cve_id LIMIT {l:UInt32}`,
    { p: pkg, s: scope, st: OPEN, l: limit + 1 });
  const shaped = rows.slice(0, limit).map((r) => shape(r, listeners, attrs, now)).sort(order);
  return { rows: shaped, total: rows.length > limit ? null : rows.length, limited: rows.length > limit };
}

/** the filter fields the list needs, from the findings' raw cve ids and the per-host exposure states */
const listFields = (cves, states) => ({ cves: [...new Set((cves || []).map((c) => String(c).slice(0, 40)))].slice(0, 50), exposure: exposureSummary(states) });

module.exports = { OPEN, EXPOSURE_TEXT, exposureOf, exposureSummary, shape, order, read, listFields };
