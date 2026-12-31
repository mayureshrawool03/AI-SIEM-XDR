'use strict';
// Package-centred vulnerability assessment (pure functions, no I/O): given where a package is installed (inventory rows) and what the CVE feed
// says about it (advisories), say for each host/version whether it is affected, and be explicit about every case where we CANNOT say.
const { compare, parsable, matchRows, distroKey } = require('./vercmp');

const ECOSYSTEM = {
  dpkg: 'Debian-family packages (dpkg)', rpm: 'RPM packages (RHEL / SUSE family)', apk: 'Alpine packages (apk)',
  pip: 'Python packages (pip)', npm: 'npm packages (global)', 'windows-os': 'Windows operating system build', 'macos-os': 'macOS operating system version',
  registry: 'Windows installed software (registry)', app: 'macOS applications', brew: 'Homebrew formulae',
  windows: 'Windows installed software', macos: 'macOS applications', sbom: 'Container image SBOM',
};
const { SOURCE_FEED, SOURCE_LABEL, SOURCE_UNSUPPORTED } = require('./feedstatus');
const ecosystemOf = (source) => ECOSYSTEM[String(source || '').toLowerCase()] || (source ? String(source) : 'unknown');
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;
const safeUrl = (u) => { try { const x = new URL(String(u)); return x.protocol === 'https:' || x.protocol === 'http:' ? x.href : null; } catch { return null; } };

// Links to an authoritative source: the feed's own references (http/https only) first, then the NVD record for a well-formed CVE id.
function advisoryLinks(a) {
  const out = [];
  for (const r of a.refs || []) { const u = safeUrl(r); if (u && !out.some((x) => x.url === u)) out.push({ url: u, label: new URL(u).hostname }); }
  if (CVE_RE.test(a.cve_id || '')) { const u = `https://nvd.nist.gov/vuln/detail/${a.cve_id.toUpperCase()}`; if (!out.some((x) => x.url === u)) out.push({ url: u, label: 'nvd.nist.gov' }); }
  return out;
}

// inventory state of one host row. `scanTs` is the newest inventory scan of that host (ms epoch, or null when the host never reported).
function inventoryState(scanTs, nowMs, staleHours) {
  if (!scanTs || !Number.isFinite(scanTs)) return { state: 'missing', age_hours: null };
  const age = (nowMs - scanTs) / 3600000;
  return { state: age > staleHours ? 'stale' : 'fresh', age_hours: Math.max(0, Math.round(age * 10) / 10) };
}

// Highest fixed_version among the CVEs that affect this installed version (the version that fixes all of them), by version comparison, never by string order.
function recommendedUpgrade(affecting) {
  let best = null;
  for (const a of affecting) if (a.fixed_version && (!best || compare(a.ecosystem || '', a.fixed_version, best.version) > 0)) best = { version: a.fixed_version, source: a.source || null, updated: a.updated || null, distro: a.distro || '' };
  return best;
}

// host: { version, source (package manager: dpkg|rpm|apk|...), distro (distroKey of the host OS or '') , name }
// feed: { state: 'available'|'unavailable', reason?, total, packages, newest, sources[] }
// Returns { state, affecting[], coverage, caveats[], upgrade }
//   state: affected | no_known_cves | cve_data_unavailable | version_unmatched
function assessVersion(version, advisories, feed, host = {}) {
  const caveats = [];
  if (!feed || feed.state !== 'available') return { state: 'cve_data_unavailable', affecting: [], coverage: 'unknown', caveats: [feed && feed.reason ? feed.reason : 'no CVE feed is loaded'], upgrade: null };
  const cover = advisories.length ? 'package_in_feed' : 'package_not_in_feed';
  if (!version || !parsable(version)) return { state: 'version_unmatched', affecting: [], coverage: cover, caveats: ['the installed version has no numeric component, so it cannot be compared with the advisory ranges'], upgrade: null };
  const source = host.source || '', distro = host.distro || '';
  // advisories are already selected by package name (including source-package aliases); matchRows applies the same ecosystem/distro/range rules as the processor
  const affecting = matchRows(advisories, host.name || (advisories[0] && advisories[0].package) || '', version, source, distro, () => [...new Set(advisories.map((a) => String(a.package || '').toLowerCase()))]);
  affecting.sort((a, b) => (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0) || Number(b.cvss || 0) - Number(a.cvss || 0) || String(a.cve_id).localeCompare(String(b.cve_id)));
  const upstream = affecting.filter((a) => a.match_mode === 'upstream');
  if (upstream.length && /[-~+]/.test(String(version).replace(/^\d+:/, ''))) caveats.push('an upstream-range advisory was applied to a version with a distro revision; upstream ranges ignore distro backports, so a package patched by the distro can still show as affected. Distro advisories (OSV Debian/Ubuntu/RPM data) avoid this.');
  if (affecting.some((a) => a.approximate)) caveats.push('this host is CentOS: it was matched to Red Hat (RHEL) advisories of the same major release. CentOS rebuilds RHEL, so the fixes are right in substance, but release strings differ (.centos) and CentOS may have stopped receiving them (CentOS 8 ended in 2021), so treat this as approximate.');
  const skipped = advisories.filter((a) => a.ecosystem && a.ecosystem === source && a.distro && !distro);
  if (skipped.length) caveats.push(`${skipped.length} distro-specific advisor${skipped.length === 1 ? 'y was' : 'ies were'} not applied because this host's distribution is unknown (the agent did not report an OS name and version)`);
  const wrongDistro = advisories.some((a) => a.ecosystem && a.ecosystem === source && a.distro && distro && a.distro !== distro);
  const anyApplicable = advisories.some((a) => !a.ecosystem || (a.ecosystem === source && (!a.distro || a.distro === distro)));
  if (advisories.length && !anyApplicable && wrongDistro) caveats.push('the feed has advisories for this package only for other distributions than this host\'s, so none could be applied');
  return { state: affecting.length ? 'affected' : 'no_known_cves', affecting, coverage: cover, caveats, upgrade: recommendedUpgrade(affecting) };
}

// hosts: [{asset_id, hostname, version, arch, source, os_name, os_version, scan_ts(ms|null), ...}]
function assessHosts(hosts, advisories, feed, { nowMs = Date.now(), staleHours = 24, name = '', distroStatus = null } = {}) {
  return hosts.map((h) => {
    const inv = inventoryState(h.scan_ts, nowMs, staleHours);
    const distro = distroKey(h.os_name, h.os_version);
    const a = assessVersion(h.version, advisories, feed, { source: h.source, distro, name });
    const via = [...new Set(a.affecting.map((x) => x.matched_name).filter((n) => n && n !== String(name).toLowerCase()))];
    // A verdict of "no known CVEs" is only meaningful when advisories for THIS host's distribution were actually imported and are usable.
    // Language packages and the OS itself have their own advisory feeds (keyed 'src:<source>'); everything else follows the host's distribution feed.
    const own = Object.prototype.hasOwnProperty.call(SOURCE_FEED, h.source);
    const ds = distroStatus ? (own ? distroStatus['src:' + h.source] : (distro ? distroStatus[distro] : null)) : null;
    const scope = own ? SOURCE_LABEL[h.source] : distro;
    // Data older than the configured hard limit must not back a "no known CVEs" verdict: the assessment becomes UNAVAILABLE (an affected result stays, with a warning).
    if (ds && ds.usable === false && ['stale', 'failed_with_previous', 'running', 'partial', 'current'].includes(ds.state)) {
      const why = ds.stale_reason || 'the loaded advisory data is too old to use';
      if (a.state === 'no_known_cves') return { ...h, distro, inventory: inv.state, inventory_age_hours: inv.age_hours, ...a, state: 'cve_data_unavailable', coverage: 'unknown', caveats: [...a.caveats, `advisories for ${scope} are unusable: ${why}`], matched_via: via, affecting_keys: [], affecting: [], affecting_modes: {} };
      a.caveats = [...a.caveats, `advisories for ${scope} may be out of date: ${why}`];
    }
    // Sources with no advisory feed at all (Windows registry software, macOS apps, Homebrew): "no known CVEs" would be a claim nobody checked.
    if (Object.prototype.hasOwnProperty.call(SOURCE_UNSUPPORTED, h.source) && a.state === 'no_known_cves') {
      return { ...h, distro, inventory: inv.state, inventory_age_hours: inv.age_hours, ...a, state: 'cve_data_unavailable', coverage: 'unknown', caveats: [...a.caveats, SOURCE_UNSUPPORTED[h.source]], matched_via: via, affecting_keys: [], affecting: [], affecting_modes: {} };
    }
    if (a.state === 'no_known_cves' && ds && ['empty', 'failed', 'schema_missing', 'unsupported', 'unmanaged'].includes(ds.state)) {
      if (own) return { ...h, distro, inventory: inv.state, inventory_age_hours: inv.age_hours, ...a, state: 'cve_data_unavailable', coverage: 'unknown', caveats: [...a.caveats, `no advisories are loaded for ${scope} (${ds.state === 'failed' ? 'the last import failed' : ds.state === 'schema_missing' ? 'the schema is incomplete' : 'nothing imported yet'}), so nothing can be said`], matched_via: via, affecting_keys: [], affecting: [], affecting_modes: {} };
      a.coverage = 'distro_feed_missing';
      a.caveats = [...a.caveats, ds.state === 'unsupported' ? `no distro advisory source is supported for ${distro}; only upstream ranges were checked` : ds.state === 'unmanaged' ? `advisories for ${distro} were not loaded by the importer (only the data that happens to be in the feed was checked)` : `no distro advisories are loaded for ${distro} (${ds.state === 'failed' ? 'the last import failed' : ds.state === 'schema_missing' ? 'the schema is incomplete' : 'nothing imported yet'}), so only upstream ranges were checked`];
    }
    return { ...h, distro, inventory: inv.state, inventory_age_hours: inv.age_hours, ...a, matched_via: via, affecting_keys: a.affecting.map((x) => `${x.cve_id}|${x.source || ''}`), affecting: a.affecting.map((x) => x.cve_id), affecting_modes: Object.fromEntries(a.affecting.map((x) => [x.cve_id, x.match_mode])) };
  });
}

// Latest AVAILABLE version for one host's package, from the package-index store (siem.package_latest). Never guessed:
// every unavailable case says why. `rows` are package_latest rows for this package name; `meta` = { state, reason, newest }.
function latestForHost(host, rows, meta, { nowMs = Date.now(), staleDays = 14, status = null } = {}) {
  const no = (reason, state) => ({ available: false, value: null, source: null, source_ref: null, fetched: null, relation: null, state: state || 'unavailable', reason });
  if (host.source !== 'dpkg') return no(`package-index import supports Debian/Ubuntu (dpkg) only; there is no latest-version source for ${host.source || 'this'} packages`, 'unsupported');
  if (!host.distro) return no('the host\'s distribution is unknown, so the matching package index cannot be chosen', 'unsupported');
  const st = status && status[host.distro];
  // the per-distribution import state explains WHY there is nothing (or something old), so it is checked before the generic store state
  if (st && st.state === 'unsupported') return no(st.reason || `no package-index importer supports ${host.distro}`, 'unsupported');
  if (st && st.state === 'schema_missing') return no('the package-index store is missing: apply migrations 010 and 011', 'schema_missing');
  if (st && st.state === 'failed') return no(`the last package-index import for ${host.distro} failed${st.last_attempt && st.last_attempt.message ? ': ' + st.last_attempt.message : ''}`, 'failed');
  if (st && st.state === 'empty') return no(`no package index has been imported for ${host.distro} yet (the automatic importer, or feedctl.py refresh, fills it)`, 'empty');
  if (st && st.state === 'running' && st.usable === false) return no(`the first package-index import for ${host.distro} is running`, 'running');
  if (st && st.usable === false) return no(`the loaded package index for ${host.distro} is too old to use${st.stale_reason ? ': ' + st.stale_reason : ''}`, 'stale');
  if (!meta || meta.state !== 'available') return no(meta && meta.reason ? meta.reason : 'no package index has been loaded', 'empty');
  const r = (rows || []).find((x) => x.ecosystem === 'dpkg' && x.distro === host.distro);
  if (!r) return no(`no loaded package index for ${host.distro} lists this package (it may be a local or third-party package, or the index for ${host.distro} has not been imported)`);
  const f = msOf(r.fetched);
  const rel = compare('dpkg', host.version, r.latest_version);
  const state = st ? st.state : 'current';
  return { available: true, value: r.latest_version, source: r.source || 'package-index', source_ref: r.source_ref || '', fetched: r.fetched, stale: st ? (state === 'stale' || (st.age_days != null && st.age_days > staleDays)) : (f ? (nowMs - f) / 86400000 > staleDays : false),
    state, last_import: st && st.last_attempt ? { status: st.last_attempt.status, message: st.last_attempt.message, finished: st.last_attempt.finished } : null,
    relation: rel < 0 ? 'update_available' : rel === 0 ? 'up_to_date' : 'newer_than_index', reason: null };
}
const msOf = (t) => { const x = Date.parse(String(t || '').replace(' ', 'T') + 'Z'); return Number.isFinite(x) && x > 0 ? x : null; };

// Latest-version data needs a registry / distribution source this stack does not have. Never guess one.
function latestVersionInfo() {
  return { available: false, value: null, source: null, as_of: null,
    reason: 'No package index has been imported for this package, so the latest available version is unknown.',
    needed: 'The automatic importer (feeds-worker, or `feedctl.py refresh`; docs/vulnerability-feed.md) imports the Debian/Ubuntu `Packages` index of each host\'s release. RPM, Alpine and language registries (PyPI, npm, Maven) have no importer yet, so those stay unavailable.' };
}

// Query parameters: validated here so the route and its tests share one definition.
function parseParams(q) {
  const one = (v) => (Array.isArray(v) ? v[0] : v);
  const name = String(one(q.name) == null ? '' : one(q.name)).trim();
  if (!name) return { error: 'name is required' };
  if (name.length > 200 || /[\u0000-\u001f]/.test(name)) return { error: 'name must be 1-200 printable characters' };
  const asset = String(one(q.asset) == null ? '' : one(q.asset)).trim();
  if (asset.length > 200 || /[\u0000-\u001f]/.test(asset)) return { error: 'asset is not valid' };
  const version = String(one(q.version) == null ? '' : one(q.version)).trim().slice(0, 100);
  return { name, asset, version };
}

module.exports = { ecosystemOf, advisoryLinks, inventoryState, assessVersion, assessHosts, recommendedUpgrade, latestVersionInfo, latestForHost, parseParams, safeUrl, ECOSYSTEM };
