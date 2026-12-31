'use strict';
// Everything an analyst needs about ONE OWASP finding (docs/owasp-mapping.md). Read-only.
//  * Every value comes from a stored record of this finding's own host and key. A part whose query fails is listed in `unavailable`; a value that is not stored goes to `missing`.
//    Neither is ever shown as "none".
//  * Severity and status are copied from the finding (collect.js). Nothing here changes them, and no model is involved.
//  * Nothing states that something is exploitable or that an attack succeeded.
const ch = require('../ch');
const M = require('../recommend/model');
const O = require('./model');
const collect = require('./collect');
const ports = require('../routes/ports').helpers;
const { clip, iso, LINK, baseUser } = M;

const STRICT = " SETTINGS read_overflow_mode = 'throw', result_overflow_mode = 'throw', timeout_overflow_mode = 'throw'";
const q = (sql, params) => ch.query(sql + STRICT, params);
const MAX = { alerts: 25, events: 25, vulns: 50, evidence: 12 };
const uniq = (list) => [...new Set((list || []).filter((v) => v !== '' && v !== null && v !== undefined).map(String))];
const parse = (s) => { try { const v = JSON.parse(s || '{}'); return v && typeof v === 'object' ? v : {}; } catch { return {}; } };
/** only plain http(s) addresses from stored data become links */
const webUrl = (v) => { const s = String(v || '').trim(); try { const u = new URL(s); return ['http:', 'https:'].includes(u.protocol) && !u.username && !u.password && !/\s/.test(s) ? u.href : ''; } catch { return ''; } };
const cveUrl = (id) => (/^CVE-\d{4}-\d{4,}$/.test(id) ? `https://nvd.nist.gov/vuln/detail/${id}` : '');
const NO_SUCCESS = 'Not established. The stored records do not show that anything was exploited or that an attack succeeded or failed.';

/** the conditions the rule engine recorded as holding. Two stored forms: a Wazuh chain [{conditions: [{field, kind, pattern, negate, value, found, passed}]}] and a custom rule's rows
 *  [{clause, field, op, expected, actual, passed}] */
function matchedConditions(matched) {
  const rows = Array.isArray(matched) ? matched.flatMap((m) => (m && Array.isArray(m.conditions) ? m.conditions : m && m.field ? [m] : [])) : [];
  return rows.filter((c) => c && c.passed === true).slice(0, 6).map((c) => {
    const custom = c.clause !== undefined;
    const test = custom ? `${c.op} ${[].concat(c.expected === undefined ? [] : c.expected).join(', ')}` : `${c.negate ? 'does not match' : 'matches'} ${c.kind ? c.kind + ' ' : ''}${c.pattern}`;
    const value = custom ? c.actual : c.found || c.value;
    return clip(`${c.field} ${test}`.trim() + (value ? ` (value: ${clip(value, 120)})` : ''), 300);
  });
}
const blank = () => ({ why: '', rule: null, evidence: [], values: [], vulnerabilities: [], alerts: [], alerts_total: 0, events: [], incidents: [], services: [], references: [], investigate: [], remediate: [], missing: [], limits: [] });

const SOURCES = {
  async alerts(item, out, env, soft) {
    const { rule_id, asset_id } = item.ref; const p = { ...env.p, rule: rule_id, as: asset_id };
    const where = 'rule_id = {rule:String} AND asset_id = {as:String} AND ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)}';
    const rows = await soft('the alert records', () => q(`SELECT a.alert_id AS alert_id, toString(a.ts) AS at, a.level AS level, a.description AS description, a.user AS user, a.src_ip AS src_ip, a.dst_ip AS dst_ip, a.process AS process, a.location AS location,
        a.source AS source, a.event_ids AS event_ids, a.mitre_ids AS mitre_ids, a.context AS context, coalesce(nullIf(s.st, ''), 'new') AS status
      FROM (SELECT * FROM siem.alerts FINAL WHERE ${where}) AS a LEFT JOIN (SELECT alert_id, argMax(status, updated_ts) AS st FROM siem.alert_status GROUP BY alert_id) AS s ON s.alert_id = a.alert_id
      ORDER BY a.ts DESC LIMIT ${MAX.alerts}`, p), null);
    const catalogRule = env.rules.get(rule_id);
    out.rule = { id: rule_id, name: item.title, engine: rows && rows[0] ? rows[0].source : '', level: rows && rows[0] ? Math.max(...rows.map((r) => Number(r.level))) : null, definition: catalogRule ? clip(catalogRule.description, 300) : '' };
    if (!rows) { out.why = `Rule ${rule_id} raised these alerts. The alert records could not be read, so the matched values are unavailable.`; return; }
    out.alerts_total = item.count;
    out.alerts = rows.map((r) => ({ alert_id: r.alert_id, ts: iso(r.at), level: Number(r.level), status: r.status, description: clip(r.description, 200), user: clip(r.user, 60), src_ip: clip(r.src_ip, 45), href: LINK.alert(r.alert_id) }));
    const latest = rows[0];
    const conditions = latest ? matchedConditions(parse(latest.context).matched) : [];
    out.why = `Detection rule ${rule_id}${out.rule.level === null ? '' : ` (level ${out.rule.level})`} matched: ${clip(out.rule.definition || item.title, 240).replace(/\.+$/, '')}.${conditions.length ? ' The latest alert recorded these matched conditions.' : ''}`;
    for (const c of conditions) out.evidence.push({ ts: latest ? iso(latest.at) : '', text: 'Matched condition: ' + c });
    if (!conditions.length) out.missing.push('The matched conditions were not recorded on the latest alert.');
    out.evidence.push(...rows.slice(0, MAX.evidence - conditions.length).map((r) => ({ ts: iso(r.at), href: LINK.alert(r.alert_id), text: clip(`${r.description} [level ${r.level}]${r.src_ip ? ' source ' + r.src_ip : ''}${r.user ? ' user ' + r.user : ''}${r.process ? ' process ' + r.process : ''}${r.location ? ' log ' + r.location : ''}`, 300) })));
    out.values.push({ label: 'Alert records in the time range', value: String(item.count) });
    const add = (label, list) => { const v = uniq(list); if (v.length) out.values.push({ label: `${label} (latest ${rows.length} alerts)`, value: v.slice(0, 10).map((x) => clip(x, 60)).join(', ') + (v.length > 10 ? ` (+${v.length - 10} more)` : '') }); };
    add('Accounts', rows.map((r) => baseUser(r.user))); add('Source addresses', rows.map((r) => r.src_ip)); add('Destination addresses', rows.map((r) => r.dst_ip)); add('Processes', rows.map((r) => r.process)); add('ATT&CK ids on the rule', rows.flatMap((r) => r.mitre_ids || []));
    if (!rows.some((r) => r.src_ip)) out.missing.push('No source address is recorded.');
    const ids = uniq(rows.flatMap((r) => r.event_ids || [])).slice(0, MAX.events);
    out.events = ids.map((id) => ({ id, href: LINK.event(id) }));
    if (!ids.length) out.missing.push('No source event is linked to these alerts.');
    out.incidents = await soft('related incidents', () => incidentsOf(rows.map((r) => r.alert_id)), []);
  },
  async vulnerabilities(item, out, env, soft) {
    const { VULN_CTE } = require('../routes/intel'); const { scope, package: pkg, asset_id } = item.ref;
    const rows = await soft('the vulnerability findings', () => q(`${VULN_CTE} SELECT finding_id, cve_id, package, installed, fixed_version, severity, cvss, exploit_known, status, scope, image, source, toString(source_ts) AS source_at, refs, description,
        toString(first_seen) AS first_at, toString(last_seen) AS last_at, toString(scan_ts) AS scan_at FROM f WHERE package = {pkg:String} AND scope = {scope:String} AND asset_id = {as:String}
      ORDER BY status IN ('open', 'in_progress', 'acknowledged') DESC, indexOf(['low','medium','high','critical'], severity) DESC, cvss DESC, cve_id LIMIT ${MAX.vulns}`, { pkg, scope, as: asset_id }), null);
    out.why = `The ${scope === 'image' ? 'container image' : 'host'} software inventory lists ${clip(pkg, 80)} at a version the loaded vulnerability feed marks as affected. This is a version match: whether the affected code runs or can be reached is not tested.`;
    if (!rows) return;
    out.vulnerabilities = rows.map((r) => ({ finding_id: r.finding_id, cve: r.cve_id, package: r.package, installed: r.installed || '', fixed: r.fixed_version || '', severity: r.severity, cvss: Number(r.cvss) > 0 ? Number(r.cvss) : null,
      known_exploited_in_feed: !!Number(r.exploit_known), status: r.status, image: r.image || '', feed: r.source || '', feed_ts: iso(r.source_at), first_ts: iso(r.first_at), last_ts: iso(r.last_at), scan_ts: iso(r.scan_at),
      href: `#/remediation?id=${encodeURIComponent(r.finding_id)}`, advisory: cveUrl(r.cve_id) }));
    out.rule = { id: 'software inventory against vulnerability feed', name: 'Version match', engine: uniq(rows.map((r) => r.source)).join(', '), level: null, definition: '' };
    out.evidence = rows.slice(0, MAX.evidence).map((r) => ({ ts: iso(r.last_at), href: `#/remediation?id=${encodeURIComponent(r.finding_id)}`, text: clip(`${r.cve_id} (${r.severity}${Number(r.cvss) > 0 ? ', CVSS ' + Number(r.cvss).toFixed(1) : ', CVSS not recorded'}): ${r.package} installed ${r.installed || 'not recorded'}, fixed in ${r.fixed_version || 'not listed'}; ${r.status}`, 300) }));
    out.values.push({ label: 'Package', value: clip(pkg, 120) }, { label: 'Installed versions', value: uniq(rows.map((r) => r.installed)).join(', ') || 'Not recorded' }, { label: 'Fixed versions listed', value: uniq(rows.map((r) => r.fixed_version)).join(', ') || 'Not listed by the feed' },
      { label: 'Marked known exploited by the feed', value: rows.some((r) => Number(r.exploit_known)) ? 'Yes, for at least one. This is about the flaw in general, not about this host.' : 'No' });
    if (scope === 'image') out.values.push({ label: 'Images', value: uniq(rows.map((r) => r.image)).slice(0, 5).join(', ') || 'Not recorded' });
    if (rows.some((r) => !r.fixed_version)) out.missing.push('The feed lists no fixed version for at least one of these vulnerabilities.');
    if (rows.some((r) => !(Number(r.cvss) > 0))) out.missing.push('At least one vulnerability has no CVSS score.');
    out.missing.push('Exposure is not established: no stored record links this package to a listening port or shows it is reachable.');
    const urls = uniq(rows.flatMap((r) => r.refs || []).map(webUrl).filter(Boolean)).slice(0, 8);
    out.references.push(...urls.map((u) => ({ label: 'Reference from the vulnerability feed', url: u })), ...uniq(rows.map((r) => r.cve_id)).slice(0, 8).filter((c) => cveUrl(c)).map((c) => ({ label: `NVD record for ${c}`, url: cveUrl(c) })));
    const fixes = uniq(rows.map((r) => r.fixed_version));
    if (fixes.length) out.remediate.push(`Fixed versions listed by the feed: ${fixes.slice(0, 5).join(', ')}. Test before updating.`);
  },
  async config(item, out, env, soft) {
    const { check_id, asset_id, cluster } = item.ref;
    const rows = await soft('the configuration results', () => q(`SELECT resource_kind, namespace, resource_name, argMax(title, ts) AS check_title, argMax(evidence, ts) AS seen, argMax(remediation, ts) AS fix, argMax(reference, ts) AS ref, toString(min(ts)) AS first_at, toString(max(ts)) AS last_at
      FROM siem.config_risks WHERE check_id = {c:String} AND asset_id = {as:String} AND cluster = {cl:String} AND ts >= {a:DateTime64(3)} AND ts <= {b:DateTime64(3)} GROUP BY resource_kind, namespace, resource_name ORDER BY last_at DESC LIMIT 50`, { ...env.p, c: check_id, as: asset_id, cl: cluster || '' }), null);
    out.why = `Configuration check ${check_id} reported that resources fail it.`; out.rule = { id: check_id, name: item.title, engine: 'configuration check', level: null, definition: rows && rows[0] ? clip(rows[0].check_title, 240) : '' };
    if (!rows) return;
    out.evidence = rows.slice(0, MAX.evidence).map((r) => ({ ts: iso(r.last_at), text: clip(`${r.resource_kind} ${r.namespace}/${r.resource_name}: ${r.seen || 'no evidence text recorded'}`, 300) }));
    out.values.push({ label: 'Failing resources', value: String(item.count) }, { label: 'Cluster', value: cluster || 'Not recorded' });
    out.remediate.push(...uniq(rows.map((r) => r.fix)).slice(0, 3).map((x) => clip(x, 300)));
    out.references.push(...uniq(rows.map((r) => r.ref).map(webUrl).filter(Boolean)).slice(0, 5).map((u) => ({ label: 'Reference stored with the check', url: u })));
    for (const r of uniq(rows.map((x) => x.ref)).filter((x) => x && !webUrl(x)).slice(0, 3)) out.values.push({ label: 'Reference (text)', value: clip(r, 200) });
    out.limits.push('Checks report failures only: there is no record that a resource passed.');
  },
  async ports(item, out, env, soft) {
    const { proto, port, asset_id } = item.ref;
    const all = await soft('the listening-port snapshot', () => ports.listeners({ asset: asset_id }), null);
    out.why = `The latest snapshot shows ${port}/${proto} listening beyond the host. The built-in port reference marks this service as one to close or replace, and it is not approved.`;
    out.rule = { id: `port reference ${port}/${proto}`, name: item.title, engine: 'port reference', level: null, definition: '' };
    if (!all) return;
    const mine = all.filter((l) => String(l.port) === String(port) && (l.proto.startsWith('udp') ? 'udp' : 'tcp') === proto);
    out.evidence = mine.slice(0, MAX.evidence).map((l) => ({ ts: iso(l.ts), text: clip(`LISTEN ${port}/${proto} on ${l.ip || 'all addresses'}${l.process ? ' by process ' + l.process : ''}`, 200) }));
    out.values.push({ label: 'Port and protocol', value: `${port}/${proto}` }, { label: 'Bound addresses', value: uniq(mine.map((l) => l.ip || 'all addresses')).join(', ') || 'Not recorded' }, { label: 'Process', value: uniq(mine.map((l) => l.process)).join(', ') || 'Not recorded' });
    out.missing.push('Exposure beyond the host is not tested: firewall rules and network paths are not collected.');
  },
  async agent_health(item, out) {
    out.why = item.underlying === 'no data for 24 hours' ? 'No data has arrived from this host for more than 24 hours.' : 'The agent reports that it cannot read some log sources.';
    out.rule = { id: 'agent health', name: item.title, engine: 'platform', level: null, definition: '' };
    out.evidence = [{ ts: item.last_ts, text: clip(item.evidence, 400) }];
    out.limits.push('A gap in logging means activity may be invisible. It does not show that anything happened during the gap.');
  },
  async ueba(item, out, env, soft) {
    const { finding_id } = item.ref;
    const r = await soft('the behaviour finding', async () => (await q('SELECT detection, user, reason, observed, baseline, evidence_ids, alert_id, toString(window_start) AS from_at, toString(window_end) AS to_at FROM siem.ueba_findings FINAL WHERE finding_id = {i:String} LIMIT 1', { i: finding_id }))[0] || null, null);
    out.rule = { id: item.underlying, name: item.title, engine: 'UEBA', level: null, definition: '' };
    out.why = r ? clip(r.reason, 500) : 'A behaviour detection differed from the stored baseline. Its details are unavailable.';
    if (!r) return;
    const flat = (o) => Object.entries(parse(o)).filter(([, v]) => ['string', 'number', 'boolean'].includes(typeof v)).slice(0, 10).map(([k, v]) => `${k.replace(/_/g, ' ')}: ${clip(v, 80)}`).join('; ');
    out.values.push({ label: 'Observed', value: flat(r.observed) || 'Not recorded' }, { label: 'Baseline', value: flat(r.baseline) || 'Not recorded' }, { label: 'Time window (UTC)', value: `${iso(r.from_at) || 'unknown'} to ${iso(r.to_at) || 'unknown'}` }, { label: 'Account', value: baseUser(r.user) || 'Not recorded' });
    out.evidence = [{ ts: iso(r.to_at), text: clip(r.reason, 400) }];
    out.events = (r.evidence_ids || []).slice(0, MAX.events).map((id) => ({ id, href: LINK.event(id) }));
    if (r.alert_id) { out.alerts = [{ alert_id: r.alert_id, ts: '', level: null, status: '', description: 'Alert raised for this behaviour finding', href: LINK.alert(r.alert_id) }]; out.alerts_total = 1; out.incidents = await soft('related incidents', () => incidentsOf([r.alert_id]), []); }
    out.limits.push('An anomaly is a difference from this entity\'s own history, not proof of misuse.');
  },
  async incidents(item, out, env, soft) {
    const { incident_id } = item.ref;
    const rows = await soft('the incident members', () => q('SELECT alert_id, toString(ts) AS at, level, rule_id, description, hostname, event_ids FROM siem.incident_members FINAL WHERE incident_id = {i:String} ORDER BY ts DESC LIMIT 200', { i: incident_id }), null);
    out.why = `Incident ${incident_id} contains alerts whose rules (${item.underlying}) map to this category. The incident as a whole may be about more.`;
    out.rule = { id: item.underlying, name: 'Member alert rules', engine: 'incident correlation', level: null, definition: '' };
    out.incidents = [{ incident_id, title: item.title, severity: item.severity, href: LINK.incident(incident_id) }];
    if (!rows) return;
    const wanted = new Set(item.underlying.split(', '));
    const mine = rows.filter((r) => wanted.has(r.rule_id));
    out.alerts_total = item.count; out.alerts = mine.slice(0, MAX.alerts).map((r) => ({ alert_id: r.alert_id, ts: iso(r.at), level: Number(r.level), status: '', description: clip(r.description, 200), href: LINK.alert(r.alert_id) }));
    out.evidence = mine.slice(0, MAX.evidence).map((r) => ({ ts: iso(r.at), href: LINK.alert(r.alert_id), text: clip(`${r.hostname}: ${r.description} [rule ${r.rule_id}, level ${r.level}]`, 300) }));
    out.events = uniq(mine.flatMap((r) => r.event_ids || [])).slice(0, MAX.events).map((id) => ({ id, href: LINK.event(id) }));
    out.values.push({ label: 'Member alerts mapped to this category', value: String(item.count) });
  },
};
async function incidentsOf(alertIds) {
  if (!alertIds.length) return [];
  const rows = await q("SELECT DISTINCT i.incident_id AS incident_id, i.title AS title, i.severity AS severity FROM (SELECT incident_id FROM siem.incident_members FINAL WHERE alert_id IN {ids:Array(String)}) AS m INNER JOIN (SELECT * FROM siem.incidents FINAL WHERE merged_into = '') AS i ON i.incident_id = m.incident_id LIMIT 10", { ids: alertIds });
  return rows.map((r) => ({ incident_id: r.incident_id, title: clip(r.title, 180), severity: r.severity, href: LINK.incident(r.incident_id) }));
}

/** the item with this finding id in computed data, or null */
function findItem(data, id) { for (const items of data.byCategory.values()) for (const i of items) if (i.finding_id === id) return i; return null; }

const ruleCatalog = () => new Map((require('../routes/modules').wazuhRules() || []).map((r) => [`wazuh-${r.id}`, r]));
const SEVERITY_BASIS = { alerts: 'Band of the highest rule level among these alerts.', vulnerabilities: 'Worst severity of the open findings, as the vulnerability feed rates them.', config: 'Severity the configuration check gives.',
  ports: 'Fixed by the port reference.', agent_health: 'Fixed for monitoring gaps.', ueba: 'Severity UEBA gives the anomaly.', incidents: 'Severity the correlation engine gives the incident.' };

/** data = collect.compute(...); item = one of its evidence items -> the full detail. options.blast = false skips the blast radius (Slack uses that only when asked) */
async function build(data, item) {
  const category = O.categoryOf(item.category); const unavailable = [];
  const soft = async (label, fn, fallback) => { try { return await fn(); } catch (e) { console.error(`owasp detail: ${label} failed:`, String(e.message).slice(0, 300)); unavailable.push(label); return fallback; } };
  const out = blank();
  await SOURCES[item.source](item, out, { p: data.p, rules: ruleCatalog() }, soft);
  const blast = await soft('the blast radius', () => collect.blastOf(data, [item]), undefined);
  const names = (list) => (list || []).map((x) => ({ id: x.id, name: x.name, why: (x.why || []).slice(0, 2).map((w) => clip(w, 200)) }));
  // a closed finding has no "open" blast radius, but what its own records name is still known
  const known = blast ? { hosts: names(blast.known.hosts), users: names(blast.known.users), sources: names(blast.known.sources), resources: names(blast.known.assets) }
    : { hosts: item.hosts.filter((h) => h.id).map((h) => ({ id: h.id, name: h.name, why: ['Named in this finding'] })), users: item.users.map((u) => ({ id: u, name: u, why: [] })), sources: item.sources.map((s) => ({ id: s, name: s, why: [] })), resources: [] };
  const potential = blast ? { hosts: names(blast.potential.hosts), services: names(blast.potential.services) } : { hosts: [], services: [] };
  const potentialNote = blast ? '' : blast === undefined ? 'Unavailable: it could not be worked out.' : item.open ? 'Not worked out: the finding names no host, account or address.' : 'Not worked out for a closed finding.';
  const deliveries = await soft('the Slack delivery records', async () => (await q("SELECT kind, severity, status, attempts, last_error, toString(created_ts) AS created_at, toString(sent_ts) AS sent_at FROM siem.slack_outbox FINAL WHERE incident_id = {i:String} ORDER BY created_ts DESC LIMIT 10", { i: item.finding_id }))
    .map((d) => ({ kind: d.kind, severity: d.severity, status: d.status, attempts: Number(d.attempts), error: clip(d.last_error, 240), created_ts: iso(d.created_at), sent_ts: d.status === 'sent' ? iso(d.sent_at) : '' })), null);
  if (item.source !== 'incidents' && !out.incidents.length && !['alerts', 'ueba'].includes(item.source)) out.missing.push('No stored record links this kind of finding to an incident or a source event.');
  if (!item.first_ts) out.missing.push('A first observed time is not recorded: this source keeps only the latest state.');
  if (!item.hosts.length) out.missing.push('No affected host or asset is recorded.');
  const blind = data.telemetry ? O.CATALOG.mappings.find((m) => m.id === item.mapping_id) : null;
  for (const t of (blind ? blind.telemetry : [])) { const s = data.telemetry[t] || {}; if (s.stale) out.limits.push(`${O.CATALOG.telemetry[t].label}: the newest data is old (stale).`); else if (s.state !== 'receiving') out.limits.push(`${O.CATALOG.telemetry[t].label}: ${s.state === 'none' ? 'not received' : 'status unavailable'} in this time range.`); }
  return {
    finding_id: item.finding_id, source: item.source, source_label: O.SOURCE_LABEL[item.source], title: item.title, underlying: item.underlying,
    category: { id: category.id, code: O.codeOf(category.id), name: category.name, url: category.url, not_visible: category.not_visible },
    severity: item.severity, severity_basis: SEVERITY_BASIS[item.source], status: item.triage, status_text: item.status_text, open: item.open, stale: !!item.stale, observed_ts: item.observed_ts || item.last_ts,
    relation: item.relation, confidence: item.confidence, mapping: { id: item.mapping_id, basis: item.rationale },
    hosts: item.hosts, first_ts: item.first_ts, last_ts: item.last_ts, count: item.count === undefined ? null : item.count, count_label: item.count_label || '', window: data.window,
    ...out,
    investigate: [...out.investigate, ...category.investigate], remediate: [...out.remediate, ...category.remediate],
    references: [{ label: `OWASP ${O.codeOf(category.id)} ${category.name}`, url: category.url }, ...out.references],
    blast: { known, potential, potential_note: potentialNote, unknown: blast ? blast.unknown : [] }, success: NO_SUCCESS,
    links: [...item.links, ...item.hosts.filter((h) => h.id).slice(0, 5).map((h) => ({ label: `Asset ${h.name}`, href: LINK.host(h.id) }))], deliveries,
    unavailable, missing: uniq(out.missing), limits: uniq(out.limits), guidance_note: 'Investigation and remediation steps are fixed, advisory guidance. Nothing is run or changed.', generated: data.generated,
  };
}

module.exports = { build, matchedConditions, findItem, webUrl, cveUrl, NO_SUCCESS };
