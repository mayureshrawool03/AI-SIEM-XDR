// Recommendations: the logic that needs no DOM (filters, sorting, labels, what to say when there is nothing). Tested in frontend/test/recommendations.test.cjs.
// Everything shown comes from the API; nothing here adds an entity, a number or a status.
export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const STATUS_LABEL = { new: 'New', in_progress: 'In progress', resolved: 'Resolved', dismissed: 'Dismissed' };
export const STATUS_TONE = { new: 'b-medium', in_progress: 'b-muted', resolved: 'b-ok', dismissed: 'b-muted' };
export const RANGES = [['24h', '24 hours'], ['7d', '7 days'], ['30d', '30 days']];
export const BLAST = [['', 'Any'], ['1', '1 known host'], ['2-5', '2-5 known hosts'], ['6+', '6 or more known hosts'], ['unknown', 'Unknown (no host identified)'], ['spread', 'Has possibly connected hosts']];
export const EXPOSURE = [['', 'Any exposure'], ['listening', 'A listening process has the package name'], ['no_match', 'No listening process with that name'], ['unknown', 'Exposure unknown']];
export const SORTS = [['priority', 'Priority'], ['blast', 'Blast radius'], ['exposure', 'Exposure (vulnerabilities)'], ['severity', 'Severity'], ['recent', 'Latest evidence'], ['status', 'Status']];
export const STATUS_FILTERS = [['', 'Open (new and in progress)'], ['all', 'All'], ['new', 'New'], ['in_progress', 'In progress'], ['resolved', 'Resolved'], ['dismissed', 'Dismissed']];
const pick = (v, list, def) => (list.includes(v) ? v : def);

/** the filters in the page address -> a clean set; an unknown value falls back to "no filter" */
export function filtersOf(f = {}) {
  return { range: pick(f.range, RANGES.map((r) => r[0]), '7d'), severity: pick(f.severity, SEVERITIES, ''), category: typeof f.category === 'string' ? f.category : '', blast: pick(f.blast, BLAST.map((b) => b[0]), ''),
    asset: typeof f.asset === 'string' ? f.asset : '', cve: typeof f.cve === 'string' ? f.cve.trim().slice(0, 40) : '', exposure: pick(f.exposure, EXPOSURE.map((x) => x[0]), ''), pot: f.pot === '1' ? '1' : '', status: pick(f.status, STATUS_FILTERS.map((s) => s[0]), ''), sort: pick(f.sort, SORTS.map((s) => s[0]), 'priority') };
}
export const isFiltered = (c) => !!(c.severity || c.category || c.blast || c.asset || c.status || c.cve || c.exposure);
const rankSev = (s) => { const i = SEVERITIES.indexOf(s); return i < 0 ? SEVERITIES.length : i; };
const STATUS_RANK = { new: 0, in_progress: 1, resolved: 2, dismissed: 3 };
/** open work: new or in progress, plus anything closed whose evidence has grown since */
export const isOpen = (i) => i.status === 'new' || i.status === 'in_progress' || (i.new_evidence || []).length > 0;
export const blastBucket = (n) => (!n ? 'unknown' : n === 1 ? '1' : n <= 5 ? '2-5' : '6+');

export function matches(i, c) {
  if (c.severity && i.severity !== c.severity) return false;
  if (c.category && i.category !== c.category) return false;
  if (c.cve && !(i.cves || []).some((x) => x.toLowerCase().includes(c.cve.toLowerCase()))) return false;
  if (c.exposure && i.exposure !== c.exposure) return false;
  if (c.blast === 'spread') { if (!i.counts.potential_hosts) return false; } else if (c.blast && blastBucket(i.counts.known_hosts) !== c.blast) return false;
  if (c.asset && !(i.hosts.some((h) => h.id === c.asset) || (c.pot === '1' && i.potential.some((h) => h.id === c.asset)))) return false;
  if (c.status === '') return isOpen(i);
  return c.status === 'all' || i.status === c.status;
}
const recent = (a, b) => String(b.last_ts || '').localeCompare(String(a.last_ts || ''));
const blast = (a, b) => b.counts.known_hosts - a.counts.known_hosts || b.counts.potential_hosts - a.counts.potential_hosts || b.counts.known_users - a.counts.known_users;
// signs of activity come before weaknesses that nobody has been seen using
const URGENCY = ['incident', 'threat_intel', 'authentication', 'detection', 'integrity', 'exposure', 'vulnerability', 'configuration', 'agent_health', 'response', 'behavior'];
const urgency = (i) => { const n = URGENCY.indexOf(i.category); return n < 0 ? URGENCY.length : n; };
const CONF = { high: 0, medium: 1, low: 2 };
export const PRIORITY_RULE = 'Priority: severity first; then signs of activity (incidents, feed matches, alerts, file changes) before weaknesses (open ports, vulnerabilities, settings), then monitoring gaps and waiting requests, with unconfirmed anomalies last; then confidence, blast radius and the latest evidence.';
const EXPOSURE_RANK = { listening: 0, unknown: 1, no_match: 2, '': 3 };     // items that are not vulnerabilities come last
const ORDER = {
  priority: (a, b) => rankSev(a.severity) - rankSev(b.severity) || urgency(a) - urgency(b) || (CONF[a.confidence] ?? 3) - (CONF[b.confidence] ?? 3) || blast(a, b) || recent(a, b),
  blast: (a, b) => blast(a, b) || rankSev(a.severity) - rankSev(b.severity),
  exposure: (a, b) => EXPOSURE_RANK[a.exposure ?? ''] - EXPOSURE_RANK[b.exposure ?? ''] || rankSev(a.severity) - rankSev(b.severity) || blast(a, b),
  severity: (a, b) => rankSev(a.severity) - rankSev(b.severity) || blast(a, b),
  recent: (a, b) => recent(a, b) || rankSev(a.severity) - rankSev(b.severity),
  status: (a, b) => STATUS_RANK[a.status] - STATUS_RANK[b.status] || rankSev(a.severity) - rankSev(b.severity),
};
export const apply = (items, c) => items.filter((i) => matches(i, c)).sort((a, b) => ORDER[c.sort](a, b) || a.id.localeCompare(b.id));
export const openBySeverity = (items) => { const o = Object.fromEntries(SEVERITIES.map((s) => [s, 0])); for (const i of items) if (isOpen(i) && i.severity in o) o[i.severity]++; return o; };

/** the hosts that can be chosen in "Affected asset": only hosts that some recommendation names */
export function assetOptions(items, includePotential) {
  const m = new Map(); for (const i of items) for (const h of includePotential ? [...i.hosts, ...i.potential] : i.hosts) m.set(h.id, h.name);
  const names = {}; for (const n of m.values()) names[n] = (names[n] || 0) + 1;
  return [...m].map(([id, name]) => [id, names[name] > 1 && name !== id ? `${name} (${id})` : name]).sort((a, b) => a[1].localeCompare(b[1]));
}

export const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + 's'}`;
/** one line for a card: what is known and what is only possible, never added together */
export function blastText(counts) {
  const known = counts.known_hosts ? [plural(counts.known_hosts, 'host'), counts.known_users ? plural(counts.known_users, 'account') : '', counts.known_services ? plural(counts.known_services, 'service or process', 'services or processes') : '', counts.known_assets ? plural(counts.known_assets, 'other asset') : ''].filter(Boolean).join(', ')
    : ['Number of hosts unknown', counts.known_users ? plural(counts.known_users, 'account') : '', counts.known_assets ? plural(counts.known_assets, 'other asset') : ''].filter(Boolean).join(', ');
  return { known, potential: counts.potential_hosts ? `${plural(counts.potential_hosts, 'more host')} possibly connected` : 'No further connected host found in the data checked' };
}
export const kindLabel = (k) => (k === 'unconfirmed' ? 'Unconfirmed anomaly' : 'Confirmed finding');
export const KIND_HELP = { confirmed: 'The stored records directly show what is described. It does not mean an attack happened or succeeded.', unconfirmed: 'Behaviour that differs from the usual. Nothing shows that it is wrong.' };

/** what to say when the list is empty. Missing data is never presented as "no problems" */
export function emptyState(all, shown, coverage, c) {
  if (shown) return null;
  const unavailable = coverage.filter((x) => x.state === 'unavailable').map((x) => x.label);
  if (all && isFiltered(c)) return { title: 'No recommendation matches these filters', hint: `${plural(all, 'recommendation')} are hidden by the filters.`, clear: true };
  if (all) return { title: 'No open recommendations', hint: `${plural(all, 'recommendation')} are resolved or dismissed. Choose "All" under Status to see them.`, clear: false };
  if (unavailable.length) return { title: 'No recommendations could be made from the data that was readable', hint: `This is not a clean result: ${unavailable.join(', ')} could not be read.`, clear: false };
  const noData = coverage.filter((x) => ['events', 'alerts'].includes(x.key) && x.state === 'empty').length === 2;
  return noData ? { title: 'Not enough data to make recommendations', hint: 'No events or alerts are stored for this time range. Check that agents are sending data, or choose a longer range.', clear: false }
    : { title: 'No recommendations from the stored data', hint: 'None of the rules matched. This does not show that the environment is secure: see "Data used" for what could not be checked.', clear: false };
}
export function coverageSummary(coverage) {
  const n = (s) => coverage.filter((x) => x.state === s).length; const bad = n('unavailable'), none = n('empty');
  return { unavailable: bad, empty: none, ok: n('ok'), text: `Data used: ${n('ok')} sources with data, ${none} with nothing to show${bad ? `, ${bad} that could NOT be read` : ''}` };
}
/** the review step of a response request: why the button is still disabled ('' = ready) */
export function requestProblem(target, reason, typed) {
  if (String(reason).trim().length < 10) return 'Give a reason of at least 10 characters.';
  if (typed !== target) return `Type the target exactly (${target}) to confirm.`;
  return '';
}
export const statusProblem = (status, note, reviewed) => (['resolved', 'dismissed'].includes(status) && String(note).trim().length < 5 ? 'A note of at least 5 characters is required.' : !reviewed ? 'Tick the box to confirm you have reviewed this change.' : '');
/** which status changes are offered from the current one */
export const transitions = (status) => ({ new: [['in_progress', 'Start work'], ['resolved', 'Resolve'], ['dismissed', 'Dismiss']], in_progress: [['resolved', 'Resolve'], ['dismissed', 'Dismiss'], ['new', 'Return to new']], resolved: [['in_progress', 'Reopen']], dismissed: [['in_progress', 'Reopen']] }[status] || []);
export const HISTORY_LABEL = { status: 'Status changed', ai_requested: 'AI analysis requested', ai_analysis: 'AI analysis generated', ai_failed: 'AI analysis did not produce a result', response_request: 'Response action requested' };
/** a link from the API is followed only when it is a page of this console */
export const safeLink = (href) => (typeof href === 'string' && /^#\/[a-z-]+(\?[^\s\\]*)?$/.test(href) ? href : '#/recommendations');
