'use strict';
// Guided remediation: reads one vulnerability finding and what is stored about it and its host. Read-only. A part that cannot be read is reported as unavailable, never as empty.
const ch = require('../ch');
const attrs = require('../assetattrs');
const ports = require('../routes/ports').helpers;
const M = require('../recommend/model');
const recCollect = require('../recommend/collect');
const { blastRadius } = require('../recommend/blast');
const R = require('./model');
const sources = require('../configcheck/retrieve');

/** feed records for the SAME distribution release that name different fixed versions */
function feedConflicts(rows) {
  const by = new Map();
  for (const r of rows) if (r.distro && r.fixed_version) (by.get(r.distro) || by.set(r.distro, new Map()).get(r.distro)).set(r.fixed_version, r.source);
  return [...by].filter(([, v]) => v.size > 1).map(([distro, v]) => `The vulnerability feeds disagree for ${distro}: ${[...v].map(([ver, src]) => `${src} lists ${ver}`).join('; ')}. Confirm with the vendor before choosing a version.`);
}
const log = (what, e) => console.error(`remediation: ${what}:`, String(e.message).slice(0, 200));
/** -> null when the finding does not exist; throws when findings cannot be read at all */
async function read(id, now = Date.now()) {
  const { VULN_CTE } = require('../routes/intel');
  const finding = (await ch.query(`${VULN_CTE} SELECT * FROM f WHERE finding_id = {id:String} LIMIT 1`, { id }))[0];
  if (!finding) return null;
  const a = { a: finding.asset_id };
  const soft = async (what, fn, fallback) => { try { return await fn(); } catch (e) { log(what, e); return fallback; } };
  const [asset, attributes, inventory, listeners, samePackage, sameCve, advisories, history] = await Promise.all([
    soft('asset', async () => (await ch.query("SELECT asset_id, anyLast(hostname) AS hostname, anyLastIf(os_name, os_name != '') AS os_name, anyLastIf(os_version, os_version != '') AS os_version, anyLast(ips) AS ips FROM siem.assets WHERE asset_id = {a:String} GROUP BY asset_id", a))[0] || {}, {}),
    soft('attributes', async () => (await attrs.all()).map.get(finding.asset_id) || {}, {}),
    soft('inventory', async () => {
      const scan = (await ch.query('SELECT argMax(snapshot_id, ts) AS snapshot_id, toString(max(ts)) AS scan_at, count() AS n FROM siem.software_inventory WHERE asset_id = {a:String}', a))[0];
      if (!scan || !Number(scan.n)) return { scan_ts: '', versions: [], source: '' };
      const rows = await ch.query('SELECT version, source FROM siem.software_inventory WHERE asset_id = {a:String} AND snapshot_id = {s:String} AND name = {p:String} LIMIT 20', { ...a, s: scan.snapshot_id, p: finding.package });
      return { scan_ts: M.iso(scan.scan_at), versions: [...new Set(rows.map((r) => r.version))], source: rows[0] ? rows[0].source : '' };
    }, { unavailable: true, versions: [] }),
    soft('listeners', async () => { const rows = await ports.listeners({ asset: finding.asset_id }); return { state: rows.length ? 'ok' : 'none', rows }; }, { state: 'unavailable', rows: [] }),
    soft('same package', () => ch.query(`${VULN_CTE} SELECT finding_id, cve_id, severity, fixed_version FROM f WHERE asset_id = {a:String} AND package = {p:String} AND finding_id != {id:String} AND status != 'resolved' ORDER BY indexOf(['low','medium','high','critical'], severity) DESC, cve_id LIMIT 50`, { ...a, p: finding.package, id }), []),
    soft('same vulnerability', () => ch.query(`${VULN_CTE} SELECT finding_id, asset_id, hostname, package, installed, severity FROM f WHERE cve_id = {c:String} AND finding_id != {id:String} AND status != 'resolved' ORDER BY hostname LIMIT 100`, { c: finding.cve_id, id }), []),
    soft('advisories', async () => ({ state: 'ok', rows: await ch.query('SELECT source, distro, fixed_version, refs, toString(updated) AS updated FROM siem.cve_feed FINAL WHERE cve_id = {c:String} AND package = {p:String} LIMIT 20', { c: finding.cve_id, p: finding.package }) }), { state: 'unavailable', rows: [] }),
    soft('status history', async () => ({ detections: await ch.query('SELECT ts, installed FROM siem.vuln_detections WHERE finding_id = {id:String} ORDER BY ts DESC LIMIT 10', { id }), statuses: await ch.query('SELECT status, note, updated_by, updated_ts FROM siem.finding_status WHERE finding_id = {id:String} ORDER BY updated_ts DESC LIMIT 20', { id }) }), { detections: [], statuses: [], unavailable: true }),
  ]);
  const input = { finding, asset, attributes, inventory, listeners, samePackage, sameCve, advisories, now };
  const plan = R.plan(input);
  // the advisory pages this finding itself points to (only allow-listed sites), checked for the feed's fixed version once somebody has retrieved them
  const wanted = plan.citations.filter((c) => sources.allowed(c.url)).slice(0, 4).map((c, i) => ({ source: 'advisory' + i, url: c.url, publisher: c.label, title: c.url, applies: asset.os_name ? `Check that it covers ${asset.os_name} ${asset.os_version || ''}`.trim() : 'Check which release it covers',
    anchors: finding.fixed_version ? [{ text: finding.fixed_version, step: 'patch', exact: true }] : [], missing_text: `the page does not mention the fixed version ${finding.fixed_version} that the feed lists. It may cover another release, or the sources may disagree: read it before choosing a version.` }));
  const described = sources.describe(wanted, await sources.cached(wanted.map((w) => w.url)));
  described.conflicts.push(...feedConflicts(advisories.rows || []));
  for (const s of described.sources) for (const x of s.supports) {
    const step = plan.steps.find((p) => p.id === x.step); if (step) step.items.unshift({ basis: 'official', text: `${s.publisher}: “${x.excerpt}”`, refs: [s.ref] });
  }

  // blast radius, the same way as on the Recommendations page: known = in the finding; possible = connected in stored data (an estimate)
  let blast = null; let blastError = '';
  try {
    const w = recCollect.windowOf('7d', now); const p = { a: ch.ts(new Date(w.from_ms)), b: ch.ts(new Date(w.to_ms)) };
    const known = { hosts: M.bag(), users: M.bag(), sources: M.bag(), services: M.bag(), assets: M.bag() };
    known.hosts.add(finding.asset_id, asset.hostname || finding.hostname || finding.asset_id, 'This finding is on this host');
    for (const x of sameCve) known.hosts.add(x.asset_id, x.hostname || x.asset_id, `Has an open finding for ${finding.cve_id}`);
    known.services.add('package:' + finding.package, 'Package ' + finding.package, 'The affected component');
    const rows = await ch.query('SELECT asset_id, anyLast(hostname) AS hostname, anyLast(ips) AS ips FROM siem.assets GROUP BY asset_id LIMIT 5000');
    const ctx = { assets: new Map(rows.map((r) => [r.asset_id, r])), attributes: (await attrs.all().catch(() => ({ map: new Map() }))).map };
    const all = await ports.listeners({}).catch(() => null);
    const links = await recCollect.relationships([{ known }], ctx, p, all, (c) => `${c} >= {a:DateTime64(3)} AND ${c} <= {b:DateTime64(3)}`, () => {});
    blast = blastRadius({ known, unknown: [] }, ctx, links);
  } catch (e) { log('blast radius', e); blastError = 'The blast radius could not be worked out.'; }
  return { sources: described, source_urls: wanted.map((w) => w.url), finding, asset, plan, samePackage, sameCve, history, blast, blast_error: blastError, recommendation_id: M.recId('vulnerability', `${finding.scope}|${finding.package}`) };
}
module.exports = { read, feedConflicts };
