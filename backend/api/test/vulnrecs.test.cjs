'use strict';
// Vulnerability recommendations: findings behind a package, exposure evidence, list filter fields, vendor-advisory allow-list.
const test = require('node:test');
const assert = require('node:assert');
const VF = require('../src/recommend/vulnfindings');
const sources = require('../src/configcheck/retrieve');
const RM = require('../src/remediation/model');

const L = (asset, process, port = 80, proto = 'tcp') => ({ asset_id: asset, process, port, proto, ip: '0.0.0.0' });
const row = (o = {}) => ({ finding_id: 'F1', cve_id: 'CVE-2024-0001', severity: 'high', cvss: 7.5, status: 'open', exploit_known: 0, asset_id: 'a1', hostname: 'web-01', package: 'nginx', installed: '1.18.0-6ubuntu14', fixed_version: '1.18.0-6ubuntu14.5', scope: 'host', image: '', first_seen: '2026-11-20 10:00:00.000', last_seen: '2026-11-26 10:00:00.000', ...o });

test('exposure is a name match on that host only; a host without a snapshot, an unreadable snapshot and an image are unknown, never "not exposed"', () => {
  assert.strictEqual(VF.exposureOf('nginx', 'a1', 'host', [L('a1', 'nginx', 443), L('a1', 'sshd', 22)]).state, 'listening');
  assert.deepStrictEqual(VF.exposureOf('nginx', 'a1', 'host', [L('a1', 'NGINX', 443)]).ports, ['443/tcp']);
  assert.strictEqual(VF.exposureOf('nginx', 'a1', 'host', [L('a1', 'sshd', 22)]).state, 'no_match');
  assert.strictEqual(VF.exposureOf('nginx', 'a1', 'host', [L('a2', 'nginx')]).state, 'unknown', 'another host listening says nothing about this one');
  assert.strictEqual(VF.exposureOf('nginx', 'a1', 'host', null).state, 'unknown');
  assert.strictEqual(VF.exposureOf('nginx', 'a1', 'image', [L('a1', 'nginx')]).state, 'unknown');
  assert.match(VF.exposureOf('nginx', 'a1', 'host', [L('a1', 'sshd')]).text, /does not show the component is unused/);
});
test('the recommendation exposure is the strongest evidence on any host', () => {
  assert.strictEqual(VF.exposureSummary(['unknown', 'listening', 'no_match']), 'listening');
  assert.strictEqual(VF.exposureSummary(['unknown', 'no_match']), 'no_match');
  assert.strictEqual(VF.exposureSummary([]), 'unknown');
  assert.deepStrictEqual(VF.listFields(['CVE-1', 'CVE-1', 'CVE-2'], ['no_match']), { cves: ['CVE-1', 'CVE-2'], exposure: 'no_match' });
});
test('a finding row restates stored records: no fixed version is invented, a zero CVSS is "no score", an unknown severity is not trusted', () => {
  const x = VF.shape(row({ fixed_version: '', cvss: 0, severity: 'urgent' }), [L('a1', 'nginx')], new Map([['a1', { criticality: 'high', environment: 'production' }]]), Date.parse('2026-11-26T12:00:00Z'));
  assert.strictEqual(x.fixed_version, ''); assert.strictEqual(x.cvss, null); assert.strictEqual(x.severity, 'medium');
  assert.strictEqual(x.criticality, 'high'); assert.strictEqual(x.exposure.state, 'listening'); assert.strictEqual(x.age_hours, 2);
  assert.strictEqual(x.guide, '#/remediation?id=F1'); assert.ok(!('command' in x));
});
test('findings are ordered: known exploited, then severity, then host', () => {
  const rows = [row({ finding_id: 'a', severity: 'low' }), row({ finding_id: 'b', severity: 'critical' }), row({ finding_id: 'c', severity: 'low', exploit_known: 1 })].map((r) => VF.shape(r, null));
  assert.deepStrictEqual(rows.sort(VF.order).map((r) => r.finding_id), ['c', 'b', 'a']);
});
test('reading findings: only open states, a bound key, and a read failure is thrown (the route reports it, never an empty list)', async () => {
  const seen = [];
  const ch = { query: async (sql, p) => { seen.push(p); return [row(), row({ finding_id: 'F2', cve_id: 'CVE-2024-0002' })]; } };
  const out = await VF.read('host|nginx', ch, { listeners: [], limit: 1 });
  assert.strictEqual(out.rows.length, 1); assert.strictEqual(out.limited, true); assert.strictEqual(out.total, null);
  assert.deepStrictEqual(seen[0].st, VF.OPEN); assert.strictEqual(seen[0].p, 'nginx'); assert.strictEqual(seen[0].l, 2);
  assert.deepStrictEqual((await VF.read('nonsense', ch)).rows, []);
  await assert.rejects(VF.read('host|nginx', { query: async () => { throw new Error('down'); } }), /down/);
});
test('vendor advisories: nginx, Apache, OpenSSL pages may be retrieved; look-alike hosts, http and credentials may not', () => {
  assert.ok(sources.allowed('https://nginx.org/en/security_advisories.html'));
  assert.ok(sources.allowed('https://httpd.apache.org/security/vulnerabilities_24.html'));
  assert.ok(sources.allowed('https://www.openssl.org/news/vulnerabilities.html'));
  for (const bad of ['http://nginx.org/en/security_advisories.html', 'https://nginx.org.evil.example/x', 'https://evil.example/nginx.org', 'https://user:pw@nginx.org/x', 'https://nginx.org:8443/x', 'https://xnginx.org/']) assert.strictEqual(sources.allowed(bad), '', bad);
});
test('citations name a vendor only for its own domain; the label never comes from the page', () => {
  const c = RM.citations(['https://nginx.org/en/security_advisories.html', 'https://nginx.org.evil.example/a', 'http://nginx.org/insecure', 'https://ubuntu.com/security/CVE-2024-0001']);
  assert.strictEqual(c.length, 3, 'http is dropped');
  assert.strictEqual(c.find((x) => x.host === 'nginx.org').authoritative, true);
  assert.strictEqual(c.find((x) => x.host === 'nginx.org.evil.example').authoritative, false);
  assert.strictEqual(c[0].authoritative, true);
});
