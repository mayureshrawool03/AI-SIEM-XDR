'use strict';
// State of the vulnerability data feeds as the console reports it (pure functions). The importers (backend/services/feeds/feedlib.py) record every attempt in
// siem.feed_imports; this turns those rows into ONE of: running | current | stale | failed | failed_with_previous | partial | empty (never imported) | unmanaged | schema_missing | unsupported.
// `empty` (nothing loaded) is never the same as "no vulnerabilities": the package page says "CVE data unavailable" for it.
// `usable` says whether the data may support a "no known vulnerabilities" verdict at all: false when nothing is loaded, the last import never succeeded, or the data is older than `maxAgeDays` (the hard limit; `staleDays` is only the warning).

// Same mapping as feedlib.py (guarded by backend/tests/feed_targets.json, which both languages test)
const CODENAMES = new Set(['debian:11', 'debian:12', 'debian:13', 'ubuntu:20.04', 'ubuntu:22.04', 'ubuntu:24.04', 'ubuntu:24.10', 'ubuntu:25.04']);
function osvEcosystem(distro) {
  const [n, v] = String(distro || '').split(':'); if (!v) return null;
  if (n === 'debian' && CODENAMES.has(distro)) return 'Debian:' + v;
  if (n === 'ubuntu' && CODENAMES.has(distro)) { const [y, m] = v.split('.'); return m === '04' && Number(y) % 2 === 0 ? `Ubuntu:${v}:LTS` : `Ubuntu:${v}`; }
  if (n === 'rhel' || n === 'centos') return 'Red Hat:enterprise_linux:' + v;      // CentOS rebuilds RHEL: Red Hat's advisories serve both (approximate for CentOS)
  if (n === 'almalinux') return 'AlmaLinux:' + v;
  if (n === 'rocky') return 'Rocky Linux:' + v;
  if (n === 'alpine') return 'Alpine:v' + v;
  return null;
}
function indexUnsupportedReason(distro) {
  if (CODENAMES.has(distro)) return null;
  const n = String(distro || '').split(':')[0];
  if (n === 'debian' || n === 'ubuntu') return `${distro} is not a supported release for package-index import`;
  return `package-index import supports Debian and Ubuntu only; there is no trustworthy importer for ${distro || 'an unknown distribution'}`;
}
// Inventory sources that have their OWN advisory feed (not a distro feed): language packages and the operating system itself.
const SOURCE_FEED = { pip: 'osv:PyPI', npm: 'osv:npm', 'windows-os': 'msrc:windows', 'macos-os': 'nvd:macos' };
const SOURCE_LABEL = { pip: 'Python packages (pip)', npm: 'npm packages', 'windows-os': 'Windows OS builds', 'macos-os': 'macOS versions' };
// Sources the agent reports but for which no advisory source exists (said plainly, never guessed)
const SOURCE_UNSUPPORTED = {
  registry: 'Windows installed software (registry): there is no advisory source for it. Only the operating-system build is assessed (Microsoft MSRC).',
  app: 'macOS applications: there is no advisory source for them. Only the macOS version is assessed (NVD).',
  brew: 'Homebrew formulae: there is no advisory source for them (OSV has no Homebrew ecosystem).',
};
const sourceFeedName = (source) => SOURCE_FEED[source] || null;
const cveFeedName = (distro) => { const e = osvEcosystem(distro); return e ? 'osv:' + e : null; };
const indexFeedName = (distro) => 'index:' + distro;

const msOf = (t) => { const x = Date.parse(String(t || '').replace(' ', 'T') + 'Z'); return Number.isFinite(x) && x > 31536000000 ? x : null; };
const OK = new Set(['ok', 'partial', 'not_modified']);

// imports: feed_imports rows for the feed(s) of interest. total: rows currently stored in the target table. schemaOk: migrations applied.
// A `running` row is written when an import starts. It counts as running for `runningMaxMin` minutes; an older one is an interrupted run (the worker died) and is ignored,
// so the feed falls back to the state of the last finished attempt and says so in `interrupted`.
function feedStatus({ imports = [], total = 0, schemaOk = true, nowMs = Date.now(), staleDays = 3, upstreamStaleDays = 14, maxAgeDays = 0, runningMaxMin = 120 } = {}) {
  if (!schemaOk) return { state: 'schema_missing', usable: false, last_success: null, last_attempt: null, age_days: null };
  const all = imports.slice().sort((a, b) => (msOf(b.finished) || 0) - (msOf(a.finished) || 0));
  const runRow = all.find((r) => r.status === 'running');
  const running = !!runRow && !all.some((r) => r.status !== 'running' && (msOf(r.finished) || 0) >= (msOf(runRow.started) || msOf(runRow.finished) || 0)) && (nowMs - (msOf(runRow.started) || msOf(runRow.finished) || 0)) / 60000 <= runningMaxMin;
  const interrupted = !!runRow && !running && !all.some((r) => r.status !== 'running' && (msOf(r.finished) || 0) >= (msOf(runRow.started) || msOf(runRow.finished) || 0));
  const rows = all.filter((r) => r.status !== 'running');
  const last = rows[0] || null, success = rows.find((r) => OK.has(r.status)) || null;
  const age = success && msOf(success.finished) ? Math.round(((nowMs - msOf(success.finished)) / 86400000) * 10) / 10 : null;
  // The importer can succeed against a source that nobody maintains any more (OSV's per-release dumps were frozen in 2024): judge the UPSTREAM file's own date too.
  const up = success && msOf(success.feed_timestamp) ? Math.round(((nowMs - msOf(success.feed_timestamp)) / 86400000) * 10) / 10 : null;
  const tooOld = (age !== null && maxAgeDays > 0 && age > maxAgeDays) || (up !== null && maxAgeDays > 0 && up > Math.max(maxAgeDays, upstreamStaleDays));
  const loaded = !!success || total > 0;
  const mk = (state, stale_reason) => ({ state, usable: loaded && !tooOld && !['empty', 'failed', 'schema_missing'].includes(state), last_success: success, last_attempt: last, age_days: age, upstream_age_days: up,
    stale_reason: stale_reason || (tooOld ? `the data is older than the ${maxAgeDays}-day limit, so it is not used to say a package has no known CVEs` : null), interrupted, running_since: running ? (runRow.started || runRow.finished) : null });
  if (!last && !running) return mk(total > 0 ? 'unmanaged' : 'empty');
  if (running) return mk('running', null);
  if (last.status === 'failed') return mk(success ? 'failed_with_previous' : 'failed');
  if (age !== null && age > staleDays) return mk('stale', `the last successful import is ${age} days old`);
  if (up !== null && up > upstreamStaleDays) return mk('stale', `the imported file itself was last updated ${up} days ago: the source may be unmaintained`);
  return mk(last.status === 'partial' ? 'partial' : 'current');
}

// Health of the automatic importer (feeds-worker). rows: newest siem.feed_scheduler row per instance (heartbeat in "YYYY-MM-DD HH:MM:SS" UTC). `schedulerOk`: migration 012 applied.
//   disabled | schema_missing | never_started | not_running | waiting_schema | error | running | active
function schedulerStatus({ rows = [], schedulerOk = true, nowMs = Date.now() } = {}) {
  if (!schedulerOk) return { state: 'schema_missing', message: 'migration 012 is not applied, so the automatic importer cannot run or report', instances: [] };
  if (!rows.length) return { state: 'never_started', message: 'no importer worker has ever reported: the feeds-worker service is not deployed, or FEEDS_ENABLED=false with no worker at all', instances: [] };
  const inst = rows.map((r) => { const hb = msOf(r.heartbeat); const tick = Number(r.tick_s) || 60; const limit = Math.max(3 * tick, 180);
    const alive = hb !== null && (nowMs - hb) / 1000 <= limit; return { instance: r.instance, state: r.state, detail: r.detail, enabled: Number(r.enabled) === 1, heartbeat: r.heartbeat, alive, heartbeat_age_s: hb === null ? null : Math.round((nowMs - hb) / 1000), next_run: msOf(r.next_run) ? r.next_run : null, started: r.started }; });
  const live = inst.filter((i) => i.alive);
  if (!live.length) return { state: 'not_running', message: `the importer worker last reported ${inst.map((i) => i.heartbeat).sort().pop()} UTC and has stopped`, instances: inst };
  const pick = (st) => live.find((i) => i.state === st);
  const nextRun = live.map((i) => i.next_run).filter(Boolean).sort()[0] || null;
  for (const st of ['running', 'error', 'waiting_schema']) { const i = pick(st); if (i) return { state: st, message: i.detail || '', next_run: nextRun, instances: inst }; }
  if (live.every((i) => i.state === 'disabled')) return { state: 'disabled', message: live[0].detail || 'automatic import is switched off (FEEDS_ENABLED=false)', instances: inst };
  return { state: 'active', message: '', next_run: nextRun, instances: inst };
}

// The overall CVE status shown on a package page: the worst state among the feeds of the hosts' distributions (or the generic table state when no host distro is known)
const SEVERITY = ['schema_missing', 'failed', 'failed_with_previous', 'empty', 'unsupported', 'stale', 'partial', 'unmanaged', 'running', 'current'];
const worst = (list) => list.slice().sort((a, b) => SEVERITY.indexOf(a.state) - SEVERITY.indexOf(b.state))[0];
module.exports = { SOURCE_FEED, SOURCE_LABEL, SOURCE_UNSUPPORTED, sourceFeedName, osvEcosystem, indexUnsupportedReason, cveFeedName, indexFeedName, feedStatus, schedulerStatus, worst, CODENAMES, SEVERITY };
