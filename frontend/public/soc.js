// SOC overview page logic that needs no DOM (docs/soc-overview.md): wording for data states, the filter state -> API query, drill-down links that keep the scope,
// chart rows, status grid. Tested in frontend/test/soc.test.cjs.
// Wording rule: a panel with no numbers never says "safe" or "clear". It says what is missing or stopped.

export const DATA_STATE = {
  available: ['Data available', 'ok', 'The sources behind this panel produced data in the last 7 days and ingestion is current.'],
  partial: ['Partial data', 'medium', 'Some of what this panel needs is not collected or produced nothing in the last 7 days. What is shown is incomplete.'],
  no_signal: ['No matching data', 'high', 'The source is collected but produced nothing matching in the last 7 days. That does not mean the activity is not happening.'],
  stale: ['Ingestion looks stopped', 'high', 'The newest stored event is old. Nothing here describes what is happening now.'],
  unsupported: ['Not collected', 'high', 'Nothing in this deployment collects this data, so no numbers are shown.'],
};
export const dataStateOf = (s) => DATA_STATE[s] || ['Unknown', 'medium', ''];

export const SEVERITY_OPTIONS = ['low', 'medium', 'high', 'critical'];
export const STATUS_ORDER = ['new', 'investigating', 'escalated', 'false_positive', 'resolved', 'closed'];
export const STATUS_LABEL = { new: 'New', investigating: 'Investigating', escalated: 'Escalated', false_positive: 'False positive', resolved: 'Resolved', closed: 'Closed' };
export const statusLabel = (s) => STATUS_LABEL[s] || String(s || 'new');
export const SOURCE_LABEL = { 'wazuh-ruleset': 'Wazuh rules', native: 'Native rules', ioc: 'Threat intel', 'ai-detector': 'AI detector (unconfirmed)', ueba: 'UEBA (unconfirmed)', 'custom-rule': 'Custom rules' };
export const sourceLabel = (s) => SOURCE_LABEL[s] || String(s || 'other');

// page filter state (URL) -> the one query every panel sends: the same range, asset, severity and demo toggle everywhere
export function socQuery(f) {
  const q = {};
  if (f.from && f.to) { q.from = f.from; q.to = f.to; } else q.range = f.range || '24h';
  if (f.asset) q.asset = String(f.asset).slice(0, 200);
  const sev = String(f.severity || '').split(',').filter((x) => SEVERITY_OPTIONS.includes(x)); if (sev.length) q.severity = sev.join(',');
  if (f.demo === 'hide' || f.demo === 'only') q.demo = f.demo;
  return q;
}
// the scope the user keeps when drilling into another page and coming back (the URL is the state, so the browser's Back restores it)
export const keepScope = (f, extra = {}) => ({ ...socQuery(f), ...extra });
export const alertsHref = (f, extra = {}) => `#/security-events?${new URLSearchParams(Object.entries(keepScope(f, extra)).filter(([, v]) => v !== '' && v != null)).toString()}`;
// a Threat Hunting link for a search the API suggested (opening it runs a bounded query; nothing here acts on any system)
export function huntLink(h) {
  if (!h) return '';
  const p = new URLSearchParams(Object.entries({ index: h.index, q: h.q, asset: h.asset, from: h.from, to: h.to }).filter(([, v]) => v));
  return `#/discover?${p.toString()}`;
}

// ---- charts: API rows {t(epoch s), failed, success} -> chart rows [{t, band, n}]
// the API sends the bucket start as Unix seconds; the chart helpers (and ftime) read 'YYYY-MM-DD HH:MM:SS' in UTC, so convert here (a string is passed through)
export const bucketTime = (t) => (typeof t === 'number' && Number.isFinite(t) ? new Date(t * 1000).toISOString().slice(0, 19).replace('T', ' ') : t);
export function authRows(series) {
  const out = [];
  for (const r of series || []) { const t = bucketTime(r.t); out.push({ t, band: 'failed', n: r.failed }, { t, band: 'success', n: r.success }); }
  return out;
}
export const AUTH_COLORS = { failed: 'var(--sev-high)', success: 'var(--ok)' };
export const bandRows = (rows) => (rows || []).map((r) => ({ t: r.t, band: r.k, n: r.n }));
export const sourceRows = (rows) => (rows || []).map((r) => ({ t: r.t, band: sourceLabel(r.k), n: r.n }));

// severity x status grid rows in a fixed order, with totals; unknown statuses are kept (never dropped)
export function gridRows(grid) {
  const bands = ['critical', 'high', 'medium', 'low']; const seen = new Set();
  for (const b of Object.keys(grid || {})) for (const s of Object.keys(grid[b])) seen.add(s);
  const cols = STATUS_ORDER.filter((s) => seen.has(s)).concat([...seen].filter((s) => !STATUS_ORDER.includes(s)).sort());
  const rows = bands.filter((b) => grid && grid[b]).map((b) => ({ band: b, cells: Object.fromEntries(cols.map((s) => [s, Number(grid[b][s] || 0)])), total: Object.values(grid[b]).reduce((a, n) => a + Number(n), 0) }));
  return { cols, rows };
}

export function lagText(min) {
  if (min == null) return 'no events stored';
  if (min < 2) return 'just now';
  if (min < 120) return `${min} min ago`;
  if (min < 2880) return `${Math.round(min / 60)} h ago`;
  return `${Math.round(min / 1440)} d ago`;
}
// tone of an age against the "stale after" threshold
export const ageTone = (min, staleAfter) => (min == null ? 'high' : min > staleAfter * 4 ? 'high' : min > staleAfter ? 'medium' : 'ok');
export const SCOPE_NOTE = 'Every panel uses the same time range, asset and severity filter shown above, and states it.';
export const NOT_PROOF = 'Review signals are observations to look at, not evidence of compromise. Many have ordinary explanations.';
