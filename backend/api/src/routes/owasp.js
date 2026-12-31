'use strict';
// OWASP Top 10:2025 mapping (docs/owasp-mapping.md). Read-only, role `read`. There is one edition and nothing to configure.
//   GET /owasp?range=24h|7d|30d[&asset=<id>][&fresh=1]   -> every category with its state, the findings, affected assets, what was left unmapped, and data coverage
//   GET /owasp/category?id=A05&...                       -> one category: the evidence and the mapping behind each item, blast radius, guidance
//   GET /owasp/finding?id=OWF-...&range=...              -> one finding with everything stored about it (owasp/detail.js)
const O = require('../owasp/model');
const { wazuhRulesState } = require('../ruleswitch');
const collect = require('../owasp/collect');
const detail = require('../owasp/detail');
const M = require('../recommend/model');

const ITEM_LIMIT = 500; const UNMAPPED_LIMIT = 200; const FINDING_ID = /^OWF-[0-9a-f]{20}$/;
const EDITION = O.CATALOG.edition;

/** the scope of a request -> { asset, range, meta } or { reply }. `version` is accepted only as 2025 (old links), so no other edition can be asked for */
function scope(req) {
  const asked = String(req.query.version || '').trim();
  if (asked && asked !== EDITION.id) return { reply: { __status: 400, error: `only ${EDITION.name} is supported`, code: 'bad_version' } };
  return { asset: String(req.query.asset || '').slice(0, 200), range: String(req.query.range || '7d'), meta: { version: EDITION.id, version_name: EDITION.name, version_url: EDITION.url, wazuh_rules: wazuhRulesState() } };
}
const summaries = (data) => EDITION.categories.map((c) => O.summarise(c, data.byCategory.get(c.id), data.sourceState, data.telemetry, O.activeCatalog(wazuhRulesState().state)));
const telemetryList = (data) => Object.entries(O.CATALOG.telemetry).map(([key, t]) => ({ key, label: t.label, enable: t.enable, ...(data.telemetry[key] || { state: 'unavailable', hosts: 0 }) }));
/** what the evidence lists send: the record keys used to read a finding again stay on the server */
const forClient = ({ ref, ...item }) => ({ ...item, code: O.codeOf(item.category), category_name: O.categoryOf(item.category).name });
/** every category's findings in one list: open first, then severity, direct before inferred, newest */
const allFindings = (data) => [...data.byCategory.values()].flat().sort((a, b) => Number(b.open) - Number(a.open) || M.rankSev(a.severity) - M.rankSev(b.severity) || (a.relation === b.relation ? 0 : a.relation === 'direct' ? -1 : 1) || b.last_ts.localeCompare(a.last_ts) || a.finding_id.localeCompare(b.finding_id));
/** unmapped evidence, one row per source and underlying rule: how much, on how many hosts, and why it has no category */
function groupUnmapped(list) {
  const map = new Map();
  for (const i of list.filter((x) => x.status !== 'false_positive')) {
    const g = map.get(`${i.source}|${i.underlying}`) || map.set(`${i.source}|${i.underlying}`, { source: i.source, underlying: i.underlying, title: i.title, reason: i.rationale, severity: i.severity, items: 0, open: 0, hosts: new Set(), last_ts: '', links: i.links }).get(`${i.source}|${i.underlying}`);
    g.items++; if (i.open) g.open++; for (const h of i.hosts) g.hosts.add(h.id || h.name); if (i.last_ts > g.last_ts) g.last_ts = i.last_ts; if (M.rankSev(i.severity) < M.rankSev(g.severity)) g.severity = i.severity;
  }
  return [...map.values()].map((g) => ({ ...g, hosts: g.hosts.size })).sort((a, b) => M.rankSev(a.severity) - M.rankSev(b.severity) || b.items - a.items || a.underlying.localeCompare(b.underlying));
}
const matchText = (match) => (match.all ? 'every record of this source' : Object.entries(match).map(([k, v]) => `${k.replace('_', ' ')}: ${v.join(', ')}`).join('; '));

module.exports = (app, h) => {
  app.get('/owasp', ...h('read', async (req) => {
    const s = scope(req); if (s.reply) return s.reply;
    const data = await collect.get(s.range, s.asset, req.query.fresh === '1');
    const categories = summaries(data).sort(O.order); const unmapped = groupUnmapped(data.unmapped); const findings = allFindings(data);
    const count = (state) => categories.filter((c) => c.state === state).length;
    return { ...s.meta, range: data.range, window: data.window, generated: data.generated, asset: data.asset, hosts: data.hostList, categories,
      findings: findings.slice(0, ITEM_LIMIT).map(forClient), findings_total: findings.length,
      totals: { evidence: count('evidence'), no_evidence: count('no_evidence'), stale: count('stale'), not_monitored: count('not_monitored'), unavailable: count('unavailable') },
      assets: O.assetsOf(data.byCategory).slice(0, 200), unmapped: unmapped.slice(0, UNMAPPED_LIMIT), unmapped_total: unmapped.length,
      coverage: data.coverage, telemetry: telemetryList(data), notes: data.notes, priority_rule: O.PRIORITY_RULE };
  }));

  app.get('/owasp/category', ...h('read', async (req) => {
    const s = scope(req); if (s.reply) return s.reply;
    const def = O.categoryOf(String(req.query.id || ''));
    if (!def) return { __status: 404, error: `this category is not in ${s.meta.version_name}` };
    const data = await collect.get(s.range, s.asset, req.query.fresh === '1');
    const items = data.byCategory.get(def.id); const summary = O.summarise(def, items, data.sourceState, data.telemetry, O.activeCatalog(wazuhRulesState().state));
    let blast = null; let blastError = '';
    try { blast = await collect.blastOf(data, items); } catch (e) { console.error('owasp: blast radius failed:', String(e.message).slice(0, 200)); blastError = 'The blast radius could not be worked out.'; }
    const mappings = O.CATALOG.mappings.filter((m) => m.category === def.id).map((m) => ({ id: m.id, source: m.source, relation: m.relation, confidence: m.confidence, rationale: m.rationale, match: matchText(m.match),
      matched: items.filter((i) => i.mapping_id === m.id && i.source === m.source && i.status !== 'false_positive').length,
      telemetry: m.telemetry.map((t) => ({ label: O.CATALOG.telemetry[t].label, state: (data.telemetry[t] || {}).state || 'unavailable' })) }));
    return { ...s.meta, range: data.range, generated: data.generated, asset: data.asset, hosts: data.hostList, category: summary, investigate: def.investigate, remediate: def.remediate, not_visible: def.not_visible,
      evidence: items.slice(0, ITEM_LIMIT).map(forClient), evidence_total: items.length, mappings, blast, blast_error: blastError, coverage: data.coverage, notes: data.notes, priority_rule: O.PRIORITY_RULE };
  }));

  app.get('/owasp/finding', ...h('read', async (req) => {
    const s = scope(req); if (s.reply) return s.reply;
    const id = String(req.query.id || ''); if (!FINDING_ID.test(id)) return { __status: 400, error: 'that is not an OWASP finding id' };
    let data = await collect.get(s.range, s.asset, req.query.fresh === '1');
    let item = detail.findItem(data, id);
    // the list the link came from may be newer than this cached result: read again before saying it is not there
    if (!item && req.query.fresh !== '1') { data = await collect.get(s.range, s.asset, true); item = detail.findItem(data, id); }
    if (!item) {
      // "not in what was read" is not "does not exist": say which it can be
      const unread = data.coverage.filter((c) => c.state !== 'ok').map((c) => c.label);
      return unread.length ? { __status: 503, error: `This finding was not in the data that could be read. Not fully read: ${unread.join(', ')}.`, code: 'unavailable' }
        : { __status: 404, error: 'This finding is not in the selected time range. It may be older, resolved and no longer reported, or no longer mapped. Try a longer range.', code: 'not_in_range' };
    }
    return { ...s.meta, range: data.range, finding: await detail.build(data, item) };
  }));
};
module.exports.groupUnmapped = groupUnmapped;
