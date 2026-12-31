'use strict';
// OWASP Top 10 mapping: the rules for matching evidence to categories and for saying what is and is not known. Pure: no database, no network. docs/owasp-mapping.md
//  * OWASP Top 10:2025 only.
//  * A category is never "secure" or "passed". Its states are: evidence | no_evidence ("searched the telemetry that is there, nothing matched") | stale ("nothing matched, but the data is old")
//    | not_monitored | unavailable.
//  * Only a mapping in catalog.json puts evidence in a category. Everything else stays "unmapped", with the reason.
const crypto = require('crypto');
const CATALOG = require('./catalog.json');
const M = require('../recommend/model');

const SOURCES = ['alerts', 'incidents', 'vulnerabilities', 'config', 'ports', 'agent_health', 'ueba'];
const RELATIONS = ['direct', 'inferred'];
const CONFIDENCE = ['low', 'medium', 'high'];
const STATES = ['evidence', 'no_evidence', 'stale', 'not_monitored', 'unavailable'];
const MATCH_KEYS = { alerts: ['rule_ids', 'groups', 'mitre'], config: ['check_ids'], ueba: ['detections'], ports: ['ports'], vulnerabilities: ['all'], agent_health: ['all'] };
const SEV = M.SEVERITIES;                                     // critical, high, medium, low
const sevRank = (s) => M.rankSev(s);

const EDITION = '2025';                                       // the only edition this product maps to; there is nothing to configure
const NAMES = ['Broken Access Control', 'Security Misconfiguration', 'Software Supply Chain Failures', 'Cryptographic Failures', 'Injection', 'Insecure Design', 'Authentication Failures',
  'Software or Data Integrity Failures', 'Security Logging and Alerting Failures', 'Mishandling of Exceptional Conditions'];
/** the address of a category's own page on top10.owasp.org */
const officialUrl = (id, name) => `https://top10.owasp.org/2025/${id}_2025-${name.replace(/ /g, '_')}/`;

/** -> list of problems with a catalog (empty = usable). The tests run this, so a bad edit fails the build instead of dropping evidence */
function validate(c = CATALOG) {
  const bad = []; const doc = c.edition || {};
  if (doc.id !== EDITION || c.versions) bad.push(`the catalog must hold OWASP Top 10:${EDITION} and no other edition`);
  const list = doc.categories || [];
  if (list.length !== 10) bad.push('there must be ten categories');
  list.forEach((x, i) => {
    const id = `A${String(i + 1).padStart(2, '0')}`;
    if (x.id !== id || x.name !== NAMES[i] || x.url !== officialUrl(id, NAMES[i])) bad.push(`${x.id}: id, name and address must be the official ones for ${id}:${EDITION} ${NAMES[i]}`);
    if (!(x.investigate || []).length || !(x.remediate || []).length || !x.not_visible) bad.push(`${x.id}: investigate, remediate and not_visible are required`);
  });
  const seen = new Set();
  for (const m of c.mappings || []) {
    const at = `mapping ${m.id}`;
    if (!m.id || seen.has(m.id)) bad.push(`${at}: id is missing or used twice`); seen.add(m.id);
    if (!MATCH_KEYS[m.source]) { bad.push(`${at}: unknown source ${m.source}`); continue; }
    const keys = Object.keys(m.match || {}); if (!keys.length || keys.some((k) => !MATCH_KEYS[m.source].includes(k))) bad.push(`${at}: match may only use ${MATCH_KEYS[m.source].join(', ')}`);
    if (!RELATIONS.includes(m.relation) || !CONFIDENCE.includes(m.confidence)) bad.push(`${at}: relation or confidence is not valid`);
    if (!m.rationale) bad.push(`${at}: a rationale is required`);
    if (!(m.telemetry || []).length || m.telemetry.some((t) => !c.telemetry[t])) bad.push(`${at}: telemetry is missing or unknown`);
    if (!list.some((x) => x.id === m.category)) bad.push(`${at}: category ${m.category} does not exist`);
  }
  return bad;
}
const categoryOf = (id) => CATALOG.edition.categories.find((x) => x.id === id) || null;
const codeOf = (id) => `${id}:${EDITION}`;
/** one finding = one underlying record group in one category. The id does not depend on the mapping, so editing a rationale or confidence keeps links and notification history */
const findingId = (category, source, parts) => 'OWF-' + crypto.createHash('sha256').update([category, source, ...parts].map(String).join('\u0001')).digest('hex').slice(0, 20);
/** what identifies the record group of each source */
const IDENTITY = { alerts: (r) => [r.rule_id, r.asset_id], vulnerabilities: (r) => [r.scope, r.package, r.asset_id], config: (r) => [r.check_id, r.asset_id, r.cluster || ''],
  ports: (r) => [r.proto, r.port, r.asset_id], agent_health: (r) => [r.kind, r.asset_id], ueba: (r) => [r.finding_id], incidents: (r) => [r.incident_id] };

const has = (list, values) => (list || []).some((x) => (values || []).includes(x));
/** does one mapping (or unmapped entry) match one piece of raw evidence? */
function matches(match, source, e) {
  if (match.all) return true;
  if (source === 'alerts') return (match.rule_ids || []).includes(e.rule_id) || has(match.groups, e.groups) || has(match.mitre, e.mitre);
  if (source === 'config') return (match.check_ids || []).includes(e.check_id);
  if (source === 'ueba') return (match.detections || []).includes(e.detection);
  if (source === 'ports') return (match.ports || []).includes(e.port);
  return false;
}
/** -> the mappings that apply to this evidence, one per category (the most specific wins: rule id, then group, then technique; direct before inferred) */
function mappingsFor(source, e, c = CATALOG) {
  const strength = (m) => (m.relation === 'direct' ? 100 : 0) + (m.match.rule_ids && m.match.rule_ids.includes(e.rule_id) ? 50 : m.match.groups && has(m.match.groups, e.groups) ? 20 : 0) + CONFIDENCE.indexOf(m.confidence);
  const best = new Map();
  // a rule listed as unmapped on purpose stays unmapped, even if one of its groups would match a broad mapping; a mapping that names the rule itself still applies
  const refused = (c.unmapped || []).some((u) => u.source === source && (u.match.rule_ids || []).includes(e.rule_id));
  for (const m of c.mappings) {
    if (m.source !== source || !matches(m.match, source, e)) continue;
    if (refused && !(m.match.rule_ids || []).includes(e.rule_id)) continue;
    const cur = best.get(m.category); if (!cur || strength(m) > strength(cur)) best.set(m.category, m);
  }
  return [...best.entries()].map(([category, mapping]) => ({ category, mapping }));
}
/** why evidence with no mapping has none */
function unmappedReason(source, e, c = CATALOG) {
  const u = (c.unmapped || []).find((x) => x.source === source && matches(x.match, source, e));
  return u ? u.reason : 'No mapping has been written for this detection.';
}
/** what the console shows on a stored alert: the categories its rule maps to, with the finding each one belongs to, or why there is none */
function forAlert(a) {
  const e = { rule_id: a.rule_id, groups: a.groups || [], mitre: a.mitre_ids || [] };
  const categories = mappingsFor('alerts', e).sort((x, y) => x.category.localeCompare(y.category)).map(({ category, mapping }) => ({
    id: category, code: codeOf(category), name: categoryOf(category).name, url: categoryOf(category).url, relation: mapping.relation, confidence: mapping.confidence, rationale: mapping.rationale, mapping_id: mapping.id,
    finding_id: findingId(category, 'alerts', IDENTITY.alerts(a)),
  }));
  return { categories, unmapped_reason: categories.length ? '' : unmappedReason('alerts', e) };
}

/** what a set of evidence items says about one category. Priority comes only from OPEN items. Inferred evidence counts one level lower than direct evidence of the same severity,
 *  and the higher of the two wins: an open critical incident is not hidden behind a low direct alert */
function priorityOf(items) {
  const open = items.filter((i) => i.open);
  if (!open.length) return { priority: 'none', basis: items.length ? 'No open evidence: everything found is closed or marked false positive.' : 'No evidence.' };
  const top = (list) => list.reduce((a, i) => (a === '' || sevRank(i.severity) < sevRank(a) ? i.severity : a), '');
  const direct = top(open.filter((i) => i.relation === 'direct')); const inferred = top(open.filter((i) => i.relation !== 'direct'));
  const lowered = inferred ? SEV[Math.min(sevRank(inferred) + 1, SEV.length - 1)] : '';
  if (direct && (!lowered || sevRank(direct) <= sevRank(lowered))) return { priority: direct, basis: `Highest severity of open direct evidence (${direct}).` };
  return { priority: lowered, basis: `From open inferred evidence (highest severity ${inferred}), counted one level lower.` };
}

const wazuhOnly = (m) => m.source === 'alerts' && Object.keys(m.match).join() === 'rule_ids' && m.match.rule_ids.every((r) => r.startsWith('wazuh-'));
/** the catalog used to judge what is monitored: with the Wazuh rules off, mappings that only they can raise detect nothing (stored evidence is still classified) */
const activeCatalog = (rulesState, c = CATALOG) => (rulesState === 'off' ? { ...c, mappings: c.mappings.filter((m) => !wazuhOnly(m)), switched_off: c.mappings.filter(wazuhOnly) } : c);

/** items: this category's evidence; sourceState: {source: 'ok' | 'unavailable' | 'partial'}; telemetry: {key: {state: 'receiving' | 'none' | 'unavailable', hosts}}
 *  -> { state, why, monitored: [...], blind: [...], unavailable: [...] } */
function stateOf(categoryId, items, sourceState, telemetry, c = CATALOG) {
  const maps = c.mappings.filter((m) => m.category === categoryId);
  const monitored = []; const blind = []; const unavailable = [];
  const label = (t) => c.telemetry[t].label;
  for (const key of [...new Set(maps.flatMap((m) => m.telemetry))]) {
    const t = telemetry[key] || { state: 'unavailable' };
    if (t.state === 'receiving') monitored.push({ key, label: label(key), hosts: t.hosts, last_ts: t.last_ts || '', stale: !!t.stale });
    else if (t.state === 'none') blind.push({ key, label: label(key), enable: c.telemetry[key].enable });
    else unavailable.push({ key, label: label(key), reason: 'its status could not be read' });
  }
  for (const s of [...new Set(maps.map((m) => m.source))]) {
    if (sourceState[s] === 'unavailable') unavailable.push({ key: s, label: SOURCE_LABEL[s], reason: 'the stored records could not be read' });
    if (sourceState[s] === 'partial') unavailable.push({ key: s, label: SOURCE_LABEL[s], reason: 'only part of the stored records was read' });
  }
  const out = (state, why) => ({ state, why, monitored, blind, unavailable });
  const real = items.filter((i) => i.status !== 'false_positive');
  const aside = items.length - real.length;
  if (real.length) return out('evidence', `${M.plural(real.length, 'matching evidence item')}.${aside ? ` ${M.plural(aside, 'further record')} marked false positive ${aside === 1 ? 'is' : 'are'} listed but not counted.` : ''}${unavailable.length ? ' Some data could not be read, so there may be more.' : ''}`);
  if (!maps.length) return out('not_monitored', (c.switched_off || []).some((m) => m.category === categoryId) ? 'The only detections for this category are Wazuh rules, and they are switched off, so no result can be given.' : 'Nothing in this product detects this category, so no result can be given.');
  if (unavailable.length) return out('unavailable', 'Some of the data this category needs could not be read, so it is not known whether there is evidence.');
  if (!monitored.length) return out('not_monitored', 'None of the telemetry this category needs was received for this scope and time range.');
  const fp = items.length ? ` ${M.plural(items.length, 'record')} marked false positive ${items.length === 1 ? 'is' : 'are'} not counted.` : '';
  if (monitored.every((t) => t.stale)) return out('stale', `Nothing matched, but the newest data from every kind of telemetry this category uses is old, so recent activity may be missing. This is not a current result.${fp}`);
  const old = monitored.some((t) => t.stale) ? ' Some of the telemetry received is old (stale).' : '';
  return out('no_evidence', `No matching evidence was found in the telemetry received. This does not show the category is secure: only part of it can be observed.${blind.length ? ' Some relevant telemetry is not received.' : ''}${old}${fp}`);
}

const SOURCE_LABEL = { alerts: 'Alerts', incidents: 'Incidents', vulnerabilities: 'Vulnerabilities', config: 'Configuration checks', ports: 'Listening ports', agent_health: 'Agent health', ueba: 'Behaviour anomalies (UEBA)' };
const PRIORITY_RULE = 'Priority comes from open evidence only: the highest severity of direct evidence, or of inferred evidence counted one level lower, whichever is higher. It is a sorting aid, not a risk score.';

/** one category as the overview lists it */
function summarise(category, items, sourceState, telemetry, c = CATALOG) {
  const st = stateOf(category.id, items, sourceState, telemetry, c); const p = priorityOf(items);
  const hosts = new Map(); for (const i of items) for (const h of i.hosts) if (i.status !== 'false_positive') hosts.set(h.id || h.name, h.name);
  const real = items.filter((i) => i.status !== 'false_positive');
  const facets = new Map();
  for (const i of items) { const k = `${i.source}|${i.relation}|${i.severity}|${i.open ? 1 : 0}`; facets.set(k, (facets.get(k) || 0) + 1); }
  return {
    id: category.id, code: codeOf(category.id), name: category.name, url: category.url, ...st, ...p,
    relation: real.some((i) => i.relation === 'direct') ? 'direct' : real.length ? 'inferred' : 'unmapped',
    confidence: real.length ? CONFIDENCE[Math.max(...real.map((i) => CONFIDENCE.indexOf(i.confidence)))] : '',
    items: real.length, open: items.filter((i) => i.open).length, hosts: [...hosts.entries()].map(([id, name]) => ({ id, name })),
    by_source: SOURCES.reduce((o, s) => { const n = real.filter((i) => i.source === s).length; if (n) o[s] = n; return o; }, {}),
    last_ts: real.reduce((a, i) => (i.last_ts > a ? i.last_ts : a), ''),
    facets: [...facets.entries()].map(([k, n]) => { const [source, relation, severity, open] = k.split('|'); return { source, relation, severity, open: open === '1', n }; }),
  };
}
const order = (a, b) => (a.priority === 'none' ? 9 : sevRank(a.priority)) - (b.priority === 'none' ? 9 : sevRank(b.priority)) || b.open - a.open || a.id.localeCompare(b.id);

/** affected assets across categories: which categories have evidence on each, worst open severity first */
function assetsOf(byCategory) {
  const map = new Map();
  for (const [categoryId, items] of byCategory) for (const i of items) {
    if (i.status === 'false_positive') continue;
    for (const h of i.hosts) {
      const key = h.id || h.name; const a = map.get(key) || map.set(key, { id: h.id, name: h.name, categories: new Set(), items: new Set(), open: new Set(), severity: '' }).get(key);
      a.categories.add(categoryId); a.items.add(i.key);
      if (i.open) { a.open.add(i.key); if (!a.severity || sevRank(i.severity) < sevRank(a.severity)) a.severity = i.severity; }
    }
  }
  return [...map.values()].map((a) => ({ id: a.id, name: a.name, categories: [...a.categories].sort(), items: a.items.size, open: a.open.size, severity: a.severity }))
    .sort((a, b) => (a.severity ? sevRank(a.severity) : 9) - (b.severity ? sevRank(b.severity) : 9) || b.categories.length - a.categories.length || b.open - a.open || a.name.localeCompare(b.name));
}

module.exports = { EDITION, NAMES, officialUrl, categoryOf, codeOf, findingId, IDENTITY, forAlert, activeCatalog, CATALOG, SOURCES, SOURCE_LABEL, RELATIONS, CONFIDENCE, STATES, PRIORITY_RULE, validate, matches, mappingsFor, unmappedReason, priorityOf, stateOf, summarise, order, assetsOf };
