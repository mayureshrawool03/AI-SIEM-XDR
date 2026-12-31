// Pure helpers for the package detail page (no DOM): link building, route-parameter validation, wording of verdicts.
// Tested in frontend/test/pkgctx.test.cjs
export const PKG_PAGE = 'package';

// Query object for #/package?... : only non-empty values, so links stay short and a missing host/version means "all".
export function packageQuery({ name, asset, version } = {}) {
  const q = { name: String(name == null ? '' : name).trim() };
  if (asset) q.asset = String(asset); if (version) q.version = String(version);
  return q;
}
export function packageHref({ name, asset, version } = {}) {
  const q = new URLSearchParams(packageQuery({ name, asset, version })).toString();
  return `#/${PKG_PAGE}${q ? '?' + q : ''}`;
}

// f = parsed hash query. A missing or oversize name is an error shown on the page, never a request to the API.
export function readPackageParams(f) {
  const name = String((f && f.name) || '').trim();
  if (!name) return { ok: false, error: 'No package selected. Open a package from the software inventory.' };
  if (name.length > 200) return { ok: false, error: 'The package name in the link is too long.' };
  return { ok: true, name, asset: String((f && f.asset) || '').trim().slice(0, 200), version: String((f && f.version) || '').trim().slice(0, 100) };
}

// Only http(s) links are ever rendered as anchors (the API filters too; this is the second check).
export const safeHref = (u) => { try { const x = new URL(String(u)); return x.protocol === 'https:' || x.protocol === 'http:' ? x.href : null; } catch { return null; } };

// state -> [label, tone, explanation]. Tone maps onto the existing badge classes (b-critical / b-high / b-medium / b-low / b-ok).
export const VERDICT = {
  affected: ['Affected by known CVEs', 'high', 'The installed version falls inside the affected range of at least one advisory in the loaded CVE feed.'],
  no_known_cves: ['No known CVEs in loaded feed', 'ok', 'No advisory in the loaded CVE feed covers this installed version. That is not proof the package is safe.'],
  cve_data_unavailable: ['CVE data unavailable', 'medium', 'There is no usable CVE feed, so nothing can be said about this package.'],
  version_unmatched: ['Version could not be matched', 'medium', 'The installed version could not be compared with advisory ranges.'],
};
export const verdictOf = (state) => VERDICT[state] || ['Unknown', 'medium', ''];
export const INVENTORY = { fresh: ['Inventory current', 'ok'], stale: ['Inventory stale', 'medium'], missing: ['No inventory', 'high'] };
export const COVERAGE_NOTE = { package_not_in_feed: 'The feed has no entries for this package name at all, so "no known CVEs" only means nothing is recorded.', package_in_feed: '' };

// import state of a vulnerability data feed (see backend/api/src/feedstatus.js) -> [label, badge tone, one-line meaning]
export const FEED_STATE = {
  running: ['Importing now', 'low', 'An import is in progress. Data from the previous successful import (if any) stays in use until it finishes.'],
  current: ['Current', 'ok', 'Imported recently.'],
  stale: ['Stale', 'medium', 'The last successful import is older than the freshness limit; the data is still shown.'],
  failed: ['Import failed', 'high', 'The last import failed and nothing has been loaded.'],
  failed_with_previous: ['Last import failed', 'high', 'The last import failed; the older data from the previous successful import is still in use.'],
  partial: ['Partly imported', 'medium', 'Too many malformed records: the import was kept but nothing was removed.'],
  empty: ['Never imported', 'medium', 'Nothing has been imported yet.'],
  unmanaged: ['Not loaded by the importer', 'low', 'Rows exist but no import is recorded (demo fixture or a manual load).'],
  schema_missing: ['Schema incomplete', 'high', 'Database migrations 010, 011 and 012 are not all applied.'],
  unsupported: ['Unsupported source', 'medium', 'No trustworthy importer exists for this distribution or ecosystem.'],
};
export const feedStateOf = (s) => FEED_STATE[s] || ['Unknown', 'medium', ''];
// A status object from the API: data older than the configured hard limit is labelled as unusable whatever else is true of it.
export const feedBadgeOf = (st) => (st && st.usable === false && ['stale', 'failed_with_previous', 'partial', 'current'].includes(st.state) ? ['Too old to use', 'high', 'The data is older than the configured limit, so it is not used to say a package has no known CVEs.'] : feedStateOf(st && st.state));
// Health of the automatic importer (feeds-worker), see backend/api/src/feedstatus.js schedulerStatus
export const SCHEDULER_STATE = {
  active: ['Automatic import running', 'ok', 'The importer is alive and refreshes the data on its schedule.'],
  running: ['Importing now', 'low', 'An import is in progress.'],
  error: ['Last import had problems', 'high', 'The importer is alive but its last pass failed; it retries with a growing delay and keeps the previous data.'],
  waiting_schema: ['Waiting for migrations', 'medium', 'The importer cannot start until the database migrations are applied.'],
  disabled: ['Automatic import off', 'medium', 'FEEDS_ENABLED=false: nothing is imported unless an operator runs it.'],
  not_running: ['Importer not running', 'high', 'The importer has stopped reporting. Data will go stale.'],
  never_started: ['Importer never started', 'medium', 'No importer has ever reported: the feeds-worker service is not deployed.'],
  schema_missing: ['Migration 012 missing', 'high', 'The tables the automatic importer needs do not exist yet.'],
};
// Advisory feeds that belong to an inventory SOURCE rather than a distribution (language packages, the operating system itself)
export const SOURCE_FEEDS = { pip: 'Python packages (PyPI)', npm: 'npm packages (OSV)', 'windows-os': 'Windows OS builds (Microsoft MSRC)', 'macos-os': 'macOS versions (NVD)' };
export const sourceFeedLabel = (s) => SOURCE_FEEDS[s] || String(s || '');
export const schedulerStateOf = (s) => SCHEDULER_STATE[s] || ['Unknown', 'medium', ''];
// feed `source` values carry a "#2" suffix when one CVE has several version ranges for a package; show the real source
export const sourceLabel = (s) => String(s || '').replace(/#\d+$/, '');
export const LATEST_REL = { update_available: ['Update available', 'medium'], up_to_date: ['Up to date', 'ok'], newer_than_index: ['Newer than the index', 'low'] };
// "Debian 12" for a distro key such as debian:12
export const distroLabel = (k) => { const [n, v] = String(k || '').split(':'); return n ? n.charAt(0).toUpperCase() + n.slice(1) + (v ? ' ' + v : '') : ''; };

export function ageText(hours) {
  if (hours == null) return 'unknown';
  if (hours < 1) return 'less than 1 h ago';
  if (hours < 48) return `${Math.round(hours)} h ago`;
  return `${Math.round(hours / 24)} d ago`;
}
// "≥ 2.0 and < 2.15.0" from the feed's bounds
export function rangeText(start, end) {
  if (start && end) return `≥ ${start} and < ${end}`; if (start) return `≥ ${start}`; if (end) return `< ${end}`; return 'all versions';
}
