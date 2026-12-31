// OWASP Top 10 mapping: the logic that needs no DOM (filters, labels, what to say when there is nothing). Tested in frontend/test/owasp.test.cjs.
// The wording matters here: no state ever reads as "secure", "passed" or "compliant".
export const RANGES = [['24h', '24 hours'], ['7d', '7 days'], ['30d', '30 days']];
export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const STATE = {
  evidence: { label: 'Evidence found', tone: 'b-high', help: 'Stored records are mapped to this category.' },
  no_evidence: { label: 'No matching evidence found', tone: 'b-muted', help: 'The telemetry that is received was searched and nothing matched. This does not show the category is secure.' },
  stale: { label: 'Data is stale', tone: 'b-high', help: 'Nothing matched, but the newest data is old, so recent activity may be missing. This is not a current result.' },
  not_monitored: { label: 'Not monitored', tone: 'b-medium', help: 'Nothing in this product detects this category here, or the telemetry it needs is not received. No result can be given.' },
  unavailable: { label: 'Data unavailable', tone: 'b-critical', help: 'The data could not be read, so it is not known whether there is evidence.' },
};
export const PRIORITIES = [['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low'], ['none', 'No open evidence']];
export const SOURCE_LABEL = { alerts: 'Alerts', incidents: 'Incidents', vulnerabilities: 'Vulnerabilities', config: 'Configuration checks', ports: 'Listening ports', agent_health: 'Agent health', ueba: 'Behaviour anomalies' };
export const RELATION = { direct: { label: 'Direct', help: 'The rule or check identifies this kind of weakness or attack. It does not prove an application is vulnerable or was compromised.' },
  inferred: { label: 'Inferred', help: 'The evidence suggests this category but could have another explanation.' }, unmapped: { label: 'Unmapped', help: 'No mapping places this evidence in a category.' } };
export const stateInfo = (s) => (Object.prototype.hasOwnProperty.call(STATE, s) ? STATE[s] : STATE.unavailable);
export const relationInfo = (r) => (Object.prototype.hasOwnProperty.call(RELATION, r) ? RELATION[r] : RELATION.unmapped);
const pick = (v, list, def = '') => (list.includes(v) ? v : def);

export const TRIAGE = { new: 'New', investigating: 'Investigating', escalated: 'Escalated', resolved: 'Resolved', false_positive: 'False positive' };
export const triageLabel = (s) => (Object.prototype.hasOwnProperty.call(TRIAGE, s) ? TRIAGE[s] : String(s || 'Unknown'));
export const isFindingId = (v) => /^OWF-[0-9a-f]{20}$/.test(v || '');
/** the filters in the page address -> a clean set; an unknown value means "no filter". An old link naming a version is simply ignored: there is one edition */
export function filtersOf(f = {}) {
  return { range: pick(f.range, RANGES.map((r) => r[0]), '7d'), asset: typeof f.asset === 'string' ? f.asset : '', cat: /^A(0[1-9]|10)$/.test(f.cat || '') ? f.cat : '', finding: isFindingId(f.finding) ? f.finding : '',
    category: /^A(0[1-9]|10)$/.test(f.category || '') ? f.category : '',
    state: pick(f.state, Object.keys(STATE)), priority: pick(f.priority, PRIORITIES.map((p) => p[0])), source: pick(f.source, Object.keys(SOURCE_LABEL)), relation: pick(f.relation, ['direct', 'inferred']),
    severity: pick(f.severity, SEVERITIES), open: f.open === '1' ? '1' : '', q: typeof f.q === 'string' ? f.q.slice(0, 100) : '' };
}
export const isEvidenceFiltered = (c) => !!(c.source || c.relation || c.severity || c.open || c.q || c.category);
export const isFiltered = (c) => !!(c.state || c.priority || isEvidenceFiltered(c));
export const apiQuery = (c) => new URLSearchParams(Object.entries({ range: c.range, asset: c.asset }).filter(([, v]) => v)).toString();

/** how many of a category's evidence items match the evidence filters (counted from the facets the overview sends) */
export const matchingCount = (category, c) => (category.facets || []).filter((x) => (!c.source || x.source === c.source) && (!c.relation || x.relation === c.relation) && (!c.severity || x.severity === c.severity) && (!c.open || x.open)).reduce((n, x) => n + x.n, 0);
/** the categories to list. Evidence filters keep only categories with matching evidence; they never change a category's state */
export function filterCategories(categories, c) {
  const byEvidence = !!(c.source || c.relation || c.severity || c.open);
  return categories.filter((x) => (!c.state || x.state === c.state) && (!c.priority || x.priority === c.priority) && (!byEvidence || matchingCount(x, c) > 0));
}
export function filterEvidence(items, c) {
  const text = c.q.trim().toLowerCase();
  return items.filter((i) => (!c.category || i.category === c.category) && (!c.source || i.source === c.source) && (!c.relation || i.relation === c.relation) && (!c.severity || i.severity === c.severity) && (!c.open || i.open)
    && (!text || [i.title, i.underlying, i.evidence, i.mapping_id, i.finding_id || '', ...i.hosts.map((h) => h.name)].join(' ').toLowerCase().includes(text)));
}
export const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + 's'}`;

/** the headline above the categories */
export function coverageSentence(totals) {
  const are = (n) => (n === 1 ? 'is' : 'are'); const have = (n) => (n === 1 ? 'has' : 'have');
  return `Of 10 categories: ${totals.evidence} ${have(totals.evidence)} matching evidence, ${totals.no_evidence} ${have(totals.no_evidence)} none in the telemetry received, ${totals.not_monitored} ${are(totals.not_monitored)} not monitored${totals.stale ? `, ${totals.stale} ${have(totals.stale)} only stale data` : ''}${totals.unavailable ? `, and ${totals.unavailable} could NOT be checked` : ''}. This is evidence coverage, not a security score.`;
}
/** what to say when the evidence list is empty */
export function evidenceEmpty(category, shown, total, c) {
  if (shown) return null;
  if (total && isEvidenceFiltered(c)) return { title: 'No evidence matches these filters', hint: `${plural(total, 'item')} hidden by the filters.`, clear: true };
  const info = stateInfo(category.state);
  return { title: info.label, hint: category.why, clear: false };
}
export function overviewEmpty(shown, c) { return shown ? null : { title: 'No category matches these filters', hint: isEvidenceFiltered(c) ? 'No category has evidence that matches. This says nothing about categories that are not monitored.' : 'Clear the filters to see all ten categories.' }; }

/** the warning to show about the Wazuh rules, or '' when they are on */
export const rulesWarning = (w) => (w && w.state !== 'on' ? w.note : '');
