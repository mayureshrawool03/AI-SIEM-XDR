// Vulnerability Detection: CVE / advisory identifiers and the status filter, without a DOM (docs/vulnerability-feed.md). Tested in frontend/test/cvectx.test.cjs.
// An advisory id (UBUNTU-CVE-2026-1234, RHSA-2024:1234, GHSA-…) is a DIFFERENT identifier from the canonical CVE id it may mention: the data model has no alias table, so nothing here maps one to the other.
// Ids are trimmed and otherwise passed through exactly as given: not upper-cased, not cut, not rewritten.

const ID_RX = /^[A-Za-z0-9][A-Za-z0-9._:+-]{2,127}$/;
const CANON_RX = /^CVE-\d{4}-\d{4,}$/i;
export const MAX_ID = 128;
export function parseCveParam(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return { ok: false, code: 'empty', error: 'No CVE or advisory identifier was given.' };
  const s = String(raw).trim();
  if (s.length > MAX_ID) return { ok: false, code: 'too_long', error: `An identifier is at most ${MAX_ID} characters; this one has ${s.length}.` };
  if (!ID_RX.test(s)) return { ok: false, code: 'invalid_characters', error: 'A CVE or advisory identifier contains only letters, digits and . _ : + - (for example CVE-2026-1234 or UBUNTU-CVE-2026-1234).' };
  return { ok: true, id: s, kind: CANON_RX.test(s) ? 'cve' : 'advisory' };
}
export const kindLabel = (k) => (k === 'cve' ? 'CVE' : 'advisory');

// 'all' is an explicit value because an empty status cannot live in the URL (an empty parameter is dropped, which silently brought the Active default back). Missing or unknown means Active.
export const STATUSES = ['active', 'open', 'in_progress', 'accepted_risk', 'resolved', 'all'];
export const STATUS_OPTIONS = [['active', 'Active'], ['open', 'Open'], ['in_progress', 'In progress'], ['accepted_risk', 'Accepted risk'], ['resolved', 'Resolved'], ['all', 'All statuses']];
export const statusOf = (f) => (STATUSES.includes(f.status) ? f.status : 'active');
export const statusLabel = (s) => (STATUS_OPTIONS.find((o) => o[0] === s) || [0, s])[1];

// the one query the KPIs, the list and the explanation all use. An invalid id is not sent (the page says it is invalid instead).
export function vulnQuery(f) {
  const q = { asset: f.asset, demo: f.demo, q: f.q, severity: f.severity, status: statusOf(f), scope: f.scope, image: f.image, exploited: f.exploited };
  const p = f.cve ? parseCveParam(f.cve) : null; if (p && p.ok) q.cve = p.id;
  return q;
}
// "Findings for this CVE": the id exactly as shown, every status (a finding that was resolved or accepted is still a finding for that id)
export const cvePivot = (id) => ({ page: 'vulnerabilities', params: { cve: String(id).trim(), status: 'all' } });
// only a canonical CVE id has an NVD record; an advisory id would be a dead link
export const nvdUrl = (id) => (CANON_RX.test(String(id).trim()) ? 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(String(id).trim().toUpperCase()) : null);

export const CODE_TONE = { hidden_by_filters: 'medium', advisory_no_finding: 'medium', feed_newer_than_scan: 'medium', no_finding_recorded: 'high', not_affected_by_rules: 'low', package_not_installed: 'low', not_in_data: 'medium', feed_unavailable: 'high' };
export const FINDING_STATE = { recorded: ['ok', 'finding recorded'], not_recorded: ['medium', 'no finding recorded yet'], unknown: ['muted', 'findings not readable'] };
export const FINDING_TIP = 'This list is computed live from the CVE feed and the latest inventory. Findings are recorded by the processor when it handles an inventory snapshot, so a match can appear here before a finding exists.';
export const invalidInfo = (p) => ({ title: 'This is not a valid CVE or advisory identifier.', text: p.error, hint: 'Remove the filter to see all findings, or open the identifier from a package or finding.' });
