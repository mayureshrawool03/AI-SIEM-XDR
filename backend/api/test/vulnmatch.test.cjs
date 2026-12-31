'use strict';
// Vulnerability matching and "what we could not check": the rules of pkgvuln.js / vercmp.js, which the console and the recommendations rely on.
const test = require('node:test');
const assert = require('node:assert');
const V = require('../src/pkgvuln');
const C = require('../src/vercmp');

const FEED = { state: 'available', total: 10, packages: 3, newest: '2026-11-27 00:00:00', sources: [] };
const NOW = Date.parse('2026-11-28T12:00:00Z');
const host = (o) => ({ asset_id: 'a1', hostname: 'web-1', version: '3.0.11-1~deb12u2', source: 'dpkg', os_name: 'Debian GNU/Linux', os_version: '12', scan_ts: NOW - 3600e3, ...o });
const distroAdv = (o) => ({ cve_id: 'CVE-2024-0001', package: 'openssl', ecosystem: 'dpkg', distro: 'debian:12', version_start: '', version_end: '3.0.11-1~deb12u3', fixed_version: '3.0.11-1~deb12u3', severity: 'high', cvss: 7.5, source: 'osv:Debian:12', ...o });
const upstreamAdv = (o) => ({ cve_id: 'CVE-2024-0002', package: 'openssl', ecosystem: '', distro: '', version_start: '3.0.0', version_end: '3.0.12', fixed_version: '3.0.12', severity: 'high', cvss: 7.5, source: 'nvd', ...o });
const OKSTATUS = { 'debian:12': { state: 'current', usable: true } };
const run = (h, advs, ds = OKSTATUS, feed = FEED) => V.assessHosts([h], advs, feed, { nowMs: NOW, name: 'openssl', distroStatus: ds })[0];

test('a distro advisory is compared with the distro fixed version, so a backported fix is not flagged', () => {
  const patched = run(host({ version: '3.0.11-1~deb12u3' }), [distroAdv()]);
  assert.equal(patched.state, 'no_known_cves'); assert.deepStrictEqual(patched.affecting, []);
  const old = run(host({ version: '3.0.11-1~deb12u2' }), [distroAdv()]);
  assert.equal(old.state, 'affected'); assert.deepStrictEqual(old.affecting, ['CVE-2024-0001']); assert.equal(old.upgrade.version, '3.0.11-1~deb12u3'); assert.equal(old.affecting_modes['CVE-2024-0001'], 'distro');
});

test('an upstream-range advisory on a distro revision carries the backport caveat instead of a silent verdict', () => {
  const r = run(host(), [upstreamAdv()]);
  assert.equal(r.state, 'affected'); assert.equal(r.affecting_modes['CVE-2024-0002'], 'upstream'); assert.ok(r.caveats.some((c) => /ignore distro backports/.test(c)));
});

test('advisories of another distribution or ecosystem are never applied', () => {
  assert.equal(run(host(), [distroAdv({ distro: 'ubuntu:22.04' })]).state, 'no_known_cves');
  assert.equal(run(host({ source: 'rpm', version: '3.0.1-1.el9' }), [distroAdv()], { }).state === 'affected', false);
  const wrong = run(host(), [distroAdv({ distro: 'ubuntu:22.04' })]); assert.ok(wrong.caveats.some((c) => /only for other distributions/.test(c)));
});

test('distro advisories are skipped, and the skip is stated, when the host distribution is unknown', () => {
  const r = run(host({ os_name: '', os_version: '' }), [distroAdv()], null);
  assert.equal(r.state, 'no_known_cves'); assert.ok(r.caveats.some((c) => /not applied because this host's distribution is unknown/.test(c)));
});

test('"no known vulnerabilities" is only said when usable data was checked: a missing feed is "unavailable"', () => {
  const r = run(host(), [], OKSTATUS, { state: 'unavailable', reason: 'no CVE feed is loaded' });
  assert.equal(r.state, 'cve_data_unavailable'); assert.match(r.caveats[0], /no CVE feed is loaded/);
  assert.equal(run(host(), [], OKSTATUS).state, 'no_known_cves');
});

test('stale, failed or empty advisory data turns "no known CVEs" into "not checked", but never hides an affected result', () => {
  const stale = { 'debian:12': { state: 'stale', usable: false, stale_reason: 'last import 40 days ago' } };
  const none = run(host({ version: '3.0.11-1~deb12u3' }), [distroAdv()], stale);
  assert.equal(none.state, 'cve_data_unavailable'); assert.ok(none.caveats.some((c) => /unusable: last import 40 days ago/.test(c)));
  const aff = run(host(), [distroAdv()], stale); assert.equal(aff.state, 'affected'); assert.ok(aff.caveats.some((c) => /may be out of date/.test(c)));
  // a failed or never-loaded distribution feed: only upstream ranges could be checked, so the verdict carries coverage 'distro_feed_missing' (the console prints "distro advisories not loaded", not "clean")
  for (const state of ['failed', 'empty']) { const r = run(host(), [], { 'debian:12': { state, usable: false } }); assert.equal(r.state, 'no_known_cves'); assert.equal(r.coverage, 'distro_feed_missing'); assert.ok(r.caveats.some((c) => /advisories for debian:12 were not loaded|only upstream ranges|not loaded/.test(c)), state); }
  assert.equal(run(host(), [], OKSTATUS).coverage, 'package_not_in_feed');
});

test('software with no advisory source is "not checked", not "clean"', () => {
  const r = run(host({ source: 'registry', version: '1.2.3', os_name: 'Windows', os_version: '' }), [], null);
  assert.equal(r.state, 'cve_data_unavailable'); assert.ok(r.caveats.some((c) => /no advisory source/.test(c)));
});

test('an unparsable version is "version unmatched", and inventory age is reported', () => {
  assert.equal(run(host({ version: 'unknown' }), [distroAdv()]).state, 'version_unmatched');
  assert.equal(run(host({ scan_ts: NOW - 72 * 3600e3 }), []).inventory, 'stale'); assert.equal(run(host({ scan_ts: null }), []).inventory, 'missing'); assert.equal(run(host(), []).inventory, 'fresh');
});

test('version order follows dpkg and rpm rules, not string order', () => {
  assert.ok(C.compare('dpkg', '1.0~rc1-1', '1.0-1') < 0); assert.ok(C.compare('dpkg', '2:1.0-1', '1:9.9-1') > 0); assert.ok(C.compare('dpkg', '1.10-1', '1.9-1') > 0);
  assert.ok(C.compare('rpm', '1.0-1.el9_1', '1.0-1.el9_2') < 0); assert.ok(C.compare('rpm', '1.10', '1.9') > 0);
  assert.equal(C.distroKey('Ubuntu', '22.04.3'), 'ubuntu:22.04'); assert.equal(C.distroKey('Debian', 'testing'), '');
});
