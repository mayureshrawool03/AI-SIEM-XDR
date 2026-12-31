'use strict';
// OWASP Top 10:2025 mapping (src/owasp, routes/owasp.js): the catalog is the official 2025 list and matches this product's real detections, and missing data is never shown as "nothing found".
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const O = require('../src/owasp/model');
const collect = require('../src/owasp/collect');
const ch = require('../src/ch');

const BACKEND = path.join(__dirname, '..', '..');
const read = (dir, ext) => fs.readdirSync(dir).filter((f) => f.endsWith(ext)).map((f) => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n');

const OFFICIAL = ['Broken Access Control', 'Security Misconfiguration', 'Software Supply Chain Failures', 'Cryptographic Failures', 'Injection', 'Insecure Design', 'Authentication Failures',
  'Software or Data Integrity Failures', 'Security Logging and Alerting Failures', 'Mishandling of Exceptional Conditions'];
test('the catalog holds only the official OWASP Top 10:2025 ids, names and pages, and a bad edit is reported', () => {
  assert.deepStrictEqual(O.validate(), []); assert.strictEqual(O.EDITION, '2025');
  assert.deepStrictEqual(O.CATALOG.edition.categories.map((c) => [c.id, c.name]), OFFICIAL.map((n, i) => [`A${String(i + 1).padStart(2, '0')}`, n]));
  assert.strictEqual(O.categoryOf('A05').url, 'https://top10.owasp.org/2025/A05_2025-Injection/');
  assert.doesNotMatch(JSON.stringify(O.CATALOG), /2021|OWASP Top 10:20(1|2[0-4])/);
  const copy = () => JSON.parse(JSON.stringify(O.CATALOG));
  const broken = copy(); broken.mappings[0].category = 'A11'; broken.mappings[1].relation = 'certain'; broken.mappings[2].telemetry = ['firewall_logs']; delete broken.mappings[3].rationale;
  assert.strictEqual(O.validate(broken).length, 4, O.validate(broken).join('\n'));
  const old = copy(); old.edition.categories[4].name = 'Injection (old)'; assert.match(O.validate(old).join(), /official/);
  const second = copy(); second.versions = { 2021: {} }; assert.match(O.validate(second).join(), /no other edition/);
});

test('every rule, group, check and detection named in the catalog exists in this product', () => {
  const xml = read(path.join(BACKEND, 'ruleset', 'wazuh-4.14', 'rules'), '.xml').replace(/<!--[\s\S]*?-->/g, '');
  const wazuh = new Set([...xml.matchAll(/<rule\s+id="(\d+)"/g)].map((m) => 'wazuh-' + m[1]));
  const source = read(path.join(BACKEND, 'services', 'processor'), '.py') + read(path.join(BACKEND, 'services', 'ai'), '.py');
  const native = new Set([...source.matchAll(/"(sx-[a-z0-9]+-\d+)"/g)].map((m) => m[1]));
  for (const m of source.matchAll(/_win\("(\d+)"/g)) native.add('sx-win-' + m[1]);
  const groups = new Set([...xml.matchAll(/<group(?:\s+name="|>)([^<">]*)/g)].flatMap((m) => m[1].split(',')).map((g) => g.trim()));
  for (const m of source.matchAll(/"([a-z_]+)"/g)) groups.add(m[1]);
  const missing = [];
  for (const e of [...O.CATALOG.mappings, ...O.CATALOG.unmapped]) {
    for (const id of e.match.rule_ids || []) if (!(id.startsWith('wazuh-') ? wazuh : native).has(id)) missing.push(id);
    for (const g of e.match.groups || []) if (!groups.has(g)) missing.push('group ' + g);
    for (const id of [...(e.match.check_ids || []), ...(e.match.detections || [])]) if (!source.includes(`"${id}"`)) missing.push(id);
  }
  assert.deepStrictEqual(missing, []);
});

const alert = (rule_id, groups = [], mitre = []) => ({ rule_id, groups, mitre });
const cats = (source, e) => O.mappingsFor(source, e).map((h) => `${h.category}:${h.mapping.id}:${h.mapping.relation}`).sort();

test('representative evidence maps to its 2025 category', () => {
  assert.deepStrictEqual(cats('alerts', alert('wazuh-31164', ['web', 'accesslog', 'attack', 'sqlinjection'])), ['A05:web-sql-injection:direct']);
  assert.deepStrictEqual(cats('vulnerabilities', {}), ['A03:vulnerable-component:direct']);
  assert.deepStrictEqual(cats('config', { check_id: 'CTR-001' }), ['A02:workload-isolation:direct']);
  assert.deepStrictEqual(cats('config', { check_id: 'K8S-RBAC-005' }), ['A01:k8s-rbac-anonymous:direct']);
  // a repeated-failure rule matches by group and by technique: one mapping per category, the more specific one, and only inferred
  assert.deepStrictEqual(cats('alerts', alert('wazuh-5712', ['authentication_failures'], ['T1110'])), ['A07:auth-repeated-failures:inferred']);
  assert.deepStrictEqual(cats('ports', { port: 23 }), ['A04:exposed-cleartext-service:inferred']);
  assert.deepStrictEqual(cats('alerts', alert('wazuh-31122', ['web', 'accesslog', 'system_error'])), ['A10:web-server-errors:inferred']);
});

test('what the data cannot place stays unmapped, with the reason', () => {
  for (const e of [alert('wazuh-31104', ['web', 'accesslog', 'attack']), alert('wazuh-31106', ['web', 'attack']), alert('sx-ioc-100', ['ioc']), alert('sx-proc-100', ['process'], ['T1059']), alert('sx-k8s-104', ['kubernetes'], ['T1078'])]) {
    assert.deepStrictEqual(cats('alerts', e), [], e.rule_id); assert.ok(O.unmappedReason('alerts', e).length > 20);
  }
  assert.deepStrictEqual(cats('config', { check_id: 'NEW-999' }), []); assert.match(O.unmappedReason('config', { check_id: 'NEW-999' }), /No mapping has been written/);
  assert.deepStrictEqual(cats('ueba', { detection: 'new_login_source' }), []);
});

test('a stored alert carries its mapping and a stable finding id, or the reason it has none', () => {
  const a = { rule_id: 'wazuh-31164', asset_id: 'a1', groups: ['web'], mitre_ids: [] };
  const [c] = O.forAlert(a).categories; assert.deepStrictEqual([c.code, c.name, c.relation], ['A05:2025', 'Injection', 'direct']); assert.match(c.finding_id, /^OWF-[0-9a-f]{20}$/);
  assert.strictEqual(O.forAlert({ ...a }).categories[0].finding_id, c.finding_id); assert.notStrictEqual(O.forAlert({ ...a, asset_id: 'a2' }).categories[0].finding_id, c.finding_id);
  const none = O.forAlert({ rule_id: 'sx-ioc-100', asset_id: 'a1', groups: ['ioc'] }); assert.deepStrictEqual(none.categories, []); assert.ok(none.unmapped_reason);
});

const telemetry = (over = {}) => ({ ...Object.fromEntries(Object.keys(O.CATALOG.telemetry).map((k) => [k, { state: 'receiving', hosts: 2 }])), ...over });
const OK = Object.fromEntries(O.SOURCES.map((s) => [s, 'ok']));
const none = (keys) => Object.fromEntries(keys.map((k) => [k, { state: 'none', hosts: 0 }]));
const item = (over = {}) => ({ key: 'k', source: 'alerts', relation: 'direct', confidence: 'high', severity: 'high', status: 'open', open: true, hosts: [{ id: 'a', name: 'web' }], last_ts: '', ...over });

test('no evidence, not monitored and data unavailable are three different results, and none says secure', () => {
  const injection = (items, sources = OK, t = telemetry()) => O.stateOf('A05', items, sources, t);
  const quiet = injection([]); assert.strictEqual(quiet.state, 'no_evidence'); assert.match(quiet.why, /does not show the category is secure/);
  assert.strictEqual(injection([], OK, telemetry(none(['web_logs']))).state, 'not_monitored');
  assert.strictEqual(injection([], { ...OK, alerts: 'unavailable' }).state, 'unavailable');
  assert.strictEqual(injection([], { ...OK, alerts: 'partial' }).state, 'unavailable', 'a part of the data was not searched');
  assert.strictEqual(injection([], OK, telemetry({ web_logs: { state: 'unavailable' } })).state, 'unavailable');
  const found = injection([item()], { ...OK, alerts: 'partial' }); assert.strictEqual(found.state, 'evidence'); assert.match(found.why, /may be more/);
  const fp = injection([item({ status: 'false_positive', open: false })]); assert.strictEqual(fp.state, 'no_evidence'); assert.match(fp.why, /marked false positive is not counted/);
  assert.match(injection([item(), item({ key: 'z', status: 'false_positive', open: false })]).why, /^1 matching evidence item\. 1 further record marked false positive is listed but not counted\./);
  for (const s of [quiet, fp]) assert.doesNotMatch(s.why.replace(/does not show the category is secure/g, ''), /secure|passed|compliant/i);
});

test('old data is "stale", never a current "no matching evidence"; stale telemetry never hides evidence', () => {
  const old = (keys) => telemetry(Object.fromEntries(keys.map((k) => [k, { state: 'receiving', hosts: 2, stale: true, last_ts: '2026-11-01T00:00:00.000Z' }])));
  const s = O.stateOf('A05', [], OK, old(['web_logs'])); assert.strictEqual(s.state, 'stale'); assert.match(s.why, /not a current result/);
  const part = O.stateOf('A07', [], OK, old(['auth_logs'])); assert.strictEqual(part.state, 'no_evidence'); assert.match(part.why, /Some of the telemetry received is old/);
  assert.strictEqual(O.stateOf('A05', [item()], OK, old(['web_logs'])).state, 'evidence');
});

test('categories nothing can detect are "not monitored" even with every kind of telemetry', () => {
  const s = O.stateOf('A06', [], OK, telemetry()); assert.strictEqual(s.state, 'not_monitored'); assert.match(s.why, /Nothing in this product detects/);
});

test('priority uses open evidence; inferred counts one level lower and cannot be hidden by weaker direct evidence', () => {
  const p = (...items) => O.priorityOf(items).priority;
  assert.strictEqual(p(), 'none'); assert.strictEqual(p(item({ open: false, severity: 'critical' })), 'none');
  assert.strictEqual(p(item({ severity: 'high' })), 'high'); assert.strictEqual(p(item({ severity: 'high', relation: 'inferred' })), 'medium');
  assert.strictEqual(p(item({ severity: 'low' }), item({ severity: 'critical', relation: 'inferred' })), 'high');
  assert.strictEqual(p(item({ severity: 'high' }), item({ severity: 'critical', relation: 'inferred' })), 'high');
});

test('affected assets list the categories with evidence; false positives are left out', () => {
  const a = O.assetsOf(new Map([['A01', [item({ key: '1', severity: 'critical' })]], ['A05', [item({ key: '2' }), item({ key: '3', status: 'false_positive', open: false, hosts: [{ id: 'b', name: 'db' }] })]]]));
  assert.deepStrictEqual(a, [{ id: 'a', name: 'web', categories: ['A01', 'A05'], items: 2, open: 2, severity: 'critical' }]);
});

async function withDb(answer, fn) {
  const real = ch.query; const quiet = console.error; const seen = []; ch.query = async (sql, params) => { seen.push({ sql, params }); return answer(sql, params); }; console.error = () => {};
  try { collect.clearCache(); return await fn(seen); } finally { ch.query = real; console.error = quiet; collect.clearCache(); }
}
const empty = (sql) => (/count\(\) AS n FROM \(SELECT cve_id/.test(sql) ? [{ n: 0 }] : []);
const sqliRow = { rule_id: 'wazuh-31164', asset_id: 'a1', host_name: 'web-01', rule_name: 'SQL injection attempt.', max_level: 6, n: 3, n_fp: 0, n_resolved: 0, first_at: '2026-11-25 08:00:00.000', last_at: '2026-11-25 09:00:00.000', rule_groups: ['web', 'accesslog', 'sqlinjection'], mitre: [], users: [], srcs: ['203.0.113.5'], latest_id: 'al-1' };
const withAlert = (sql) => (/GROUP BY a\.rule_id, a\.asset_id/.test(sql) ? [sqliRow] : /decoder = 'web-accesslog'/.test(sql) ? [{ asset_id: 'a1' }] : empty(sql));

test('an empty platform is not monitored, not clean; without a vulnerability feed components are not monitored', () => withDb(empty, async () => {
  const d = await collect.compute('7d');
  const states = O.CATALOG.edition.categories.map((c) => O.summarise(c, d.byCategory.get(c.id), d.sourceState, d.telemetry).state);
  assert.deepStrictEqual([...new Set(states)], ['not_monitored']); assert.strictEqual(d.telemetry.software_inventory.reason, 'no vulnerability feed is loaded');
}));

test('evidence carries its rule, mapping, status, times and links; a failed source makes its categories unavailable', async () => {
  await withDb(withAlert, async (seen) => {
    const d = await collect.compute('7d'); const [e] = d.byCategory.get('A05');
    assert.deepStrictEqual([e.underlying, e.mapping_id, e.relation, e.confidence, e.status, e.severity, e.hosts[0].name], ['wazuh-31164', 'web-sql-injection', 'direct', 'high', 'open', 'low', 'web-01']);
    assert.ok(e.rationale && e.first_ts && e.last_ts); assert.strictEqual(e.links[0].href, '#/event?index=alerts&id=al-1');
    for (const x of seen.filter((y) => !/siem\.connections|port_policy|asset_attributes/.test(y.sql))) { assert.match(x.sql, /read_overflow_mode = 'throw'/, x.sql.slice(0, 80)); for (const m of x.sql.matchAll(/\{(\w+):/g)) assert.ok(x.params && m[1] in x.params, `${m[1]} missing: ${x.sql.slice(0, 90)}`); }
  });
  await withDb((sql) => { if (/GROUP BY a\.rule_id, a\.asset_id/.test(sql)) throw new Error('Code: 60. UNKNOWN_TABLE'); return withAlert(sql); }, async () => {
    const d = await collect.compute('7d');
    assert.strictEqual(d.sourceState.alerts, 'unavailable'); assert.strictEqual(d.sourceState.incidents, 'unavailable', 'incidents are found through alerts');
    assert.strictEqual(O.stateOf('A05', d.byCategory.get('A05'), d.sourceState, d.telemetry).state, 'unavailable');
    assert.strictEqual(O.stateOf('A06', [], d.sourceState, d.telemetry).state, 'not_monitored');
  });
});

test('a host filter reaches every query that has hosts, including the telemetry checks', () => withDb(withAlert, async (seen) => {
  await collect.compute('7d', 'a1');
  for (const x of seen.filter((y) => /FROM siem\.(events|containers|fim_state|software_inventory|config_risks)\b|FROM \(SELECT \* FROM siem\.alerts/.test(y.sql) && !/VULN|WITH\n st AS/.test(y.sql))) assert.ok(x.sql.includes('{asset:String}') && x.params.asset === 'a1', x.sql.slice(0, 120));
}));

const routesOf = () => { const r = {}; require('../src/routes/owasp')({ get: (p, ...f) => { r[p] = f; } }, (perm, fn) => [perm, fn]); return r; };

test('routes: read permission, 2025 with nothing configured, another edition refused, bad ids refused', async () => {
  const routes = routesOf(); assert.deepStrictEqual(Object.values(routes).map((r) => r[0]), ['read', 'read', 'read']);
  const call = (p, query) => routes[p][1]({ query, user: { name: 'v', role: 'viewer' } }, {});
  const before = process.env.OWASP_VERSION; process.env.OWASP_VERSION = '2021';                    // a leftover setting changes nothing
  try {
    await withDb(withAlert, async () => {
      const all = await call('/owasp', {}); assert.deepStrictEqual([all.version, all.categories.length, all.needs_version], ['2025', 10, undefined]);
      assert.strictEqual(all.categories.find((c) => c.id === 'A05').state, 'evidence');
      const [f] = all.findings; assert.deepStrictEqual([f.code, f.category_name, f.hosts[0].name, f.severity, f.confidence, f.relation, f.triage], ['A05:2025', 'Injection', 'web-01', 'low', 'high', 'direct', 'new']);
      assert.ok(f.evidence && f.last_ts && f.links.length && !('ref' in f));
      assert.strictEqual((await call('/owasp', { version: '2021' })).__status, 400); assert.strictEqual((await call('/owasp', { version: '2025' })).version, '2025');
      assert.strictEqual((await call('/owasp/category', { id: 'A99' })).__status, 404);
      const one = await call('/owasp/category', { id: 'A05' });
      assert.ok(one.investigate.length && one.remediate.length && one.not_visible); assert.deepStrictEqual(one.blast.known.hosts.map((x) => x.name), ['web-01']); assert.strictEqual(one.mappings.find((m) => m.id === 'web-sql-injection').matched, 1);
      assert.strictEqual((await call('/owasp/finding', { id: "x' OR 1" })).__status, 400);
      assert.strictEqual((await call('/owasp/finding', { id: 'OWF-' + '0'.repeat(20) })).__status, 404);
    });
    await withDb((sql) => { if (/GROUP BY a\.rule_id, a\.asset_id/.test(sql)) throw new Error('Code: 60. UNKNOWN_TABLE'); return empty(sql); }, async () => {
      const r = await call('/owasp/finding', { id: 'OWF-' + '0'.repeat(20) }); assert.strictEqual(r.__status, 503, 'unreadable is not "not found"');
    });
  } finally { if (before === undefined) delete process.env.OWASP_VERSION; else process.env.OWASP_VERSION = before; }
});

// ------------------------------------------------------------------ one finding's detail, and what Slack is given
const alertRow = { alert_id: 'al-1', at: '2026-11-25 09:00:00.000', level: 6, description: 'SQL injection attempt.', user: '', src_ip: '203.0.113.5', dst_ip: '', process: '', location: '/var/log/nginx/access.log', source: 'wazuh-ruleset', event_ids: ['ev-1'], mitre_ids: [], context: JSON.stringify({ matched: [{ rule_id: '31164', level: 6, conditions: [{ field: 'url', kind: 'pcre2', pattern: 'select', negate: false, value: '/a?q=select', found: '', passed: true }, { field: 'user', kind: '', pattern: 'root', negate: false, value: '', found: '', passed: false }] }] }), status: 'new' };
const withDetail = (sql) => (/AS location,\s+a\.source AS source, a\.event_ids/.test(sql) ? [alertRow] : withAlert(sql));

test('a finding detail carries ids, times, rule, why, evidence, known and potential blast radius, links, and says what is missing', () => withDb(withDetail, async () => {
  const detail = require('../src/owasp/detail');
  const d = await collect.compute('7d'); const [i] = d.byCategory.get('A05');
  const x = await detail.build(d, i);
  assert.deepStrictEqual([x.finding_id, x.category.code, x.severity, x.status, x.hosts[0].name], [i.finding_id, 'A05:2025', 'low', 'new', 'web-01']);
  assert.deepStrictEqual(x.alerts.map((a) => a.alert_id), ['al-1']); assert.deepStrictEqual(x.events.map((e) => e.href), ['#/event?index=events&id=ev-1']);
  assert.ok(x.first_ts.endsWith('Z') && x.last_ts.endsWith('Z'), 'times carry their zone');
  assert.match(x.why, /Detection rule wazuh-31164 \(level 6\) matched/); assert.strictEqual(x.evidence[0].text, 'Matched condition: url matches pcre2 select (value: /a?q=select)'); assert.strictEqual(x.evidence.filter((e) => e.text.startsWith('Matched condition')).length, 1, 'a condition that did not hold is not evidence');
  assert.deepStrictEqual(x.blast.known.sources.map((s) => s.name), ['203.0.113.5']); assert.ok(Array.isArray(x.blast.potential.hosts));
  assert.match(x.success, /Not established/); assert.strictEqual(x.references[0].url, 'https://top10.owasp.org/2025/A05_2025-Injection/');
  assert.ok(x.investigate.length && x.remediate.length && x.links.some((l) => l.href.startsWith('#/assets')));
}));

test('a part that cannot be read is listed as unavailable, not shown as none', () => withDb((sql) => { if (/AS location,\s+a\.source AS source/.test(sql)) throw new Error('timeout'); if (/slack_outbox/.test(sql)) throw new Error('UNKNOWN_TABLE'); return withAlert(sql); }, async () => {
  const detail = require('../src/owasp/detail'); const d = await collect.compute('7d');
  const x = await detail.build(d, d.byCategory.get('A05')[0]);
  assert.ok(x.unavailable.includes('the alert records') && x.unavailable.includes('the Slack delivery records')); assert.strictEqual(x.deliveries, null);
}));

test('a custom rule\'s recorded rows are read too', () => {
  const { matchedConditions } = require('../src/owasp/detail');
  assert.deepStrictEqual(matchedConditions([{ clause: 'all 1', field: 'data.verb', op: 'in', expected: ['get', 'list'], actual: 'get', passed: true }]), ['data.verb in get, list (value: get)']);
  assert.deepStrictEqual(matchedConditions(undefined), []);
});

test('only plain web addresses and real CVE ids become links', () => {
  const detail = require('../src/owasp/detail');
  for (const bad of ['javascript:alert(1)', 'file:///etc/passwd', 'https://u:p@x.test/', 'not a url', '']) assert.strictEqual(detail.webUrl(bad), '', bad);
  assert.ok(detail.webUrl('https://ubuntu.com/security/CVE-2026-1')); assert.strictEqual(detail.cveUrl('UBUNTU-1'), ''); assert.strictEqual(detail.cveUrl('CVE-2026-12345'), 'https://nvd.nist.gov/vuln/detail/CVE-2026-12345');
});

test('Slack settings: only known severities and statuses, false positives never offered, the epoch changes on each switch on', () => {
  const N = require('../src/notify/owasp'); const on = { enabled: true, severities: ['high', 'critical'], statuses: ['new'] };
  assert.deepStrictEqual(N.validate(undefined, undefined).value, N.DEFAULTS); assert.strictEqual(N.DEFAULTS.enabled, false);
  const a = N.validate(on, undefined, 111).value; assert.deepStrictEqual([a.severities, a.epoch], [['critical', 'high'], '111']);
  assert.strictEqual(N.validate(on, a, 222).value.epoch, '111'); assert.strictEqual(N.validate(on, { ...a, enabled: false }, 333).value.epoch, '333');
  for (const bad of [{ ...on, statuses: ['false_positive'] }, { ...on, severities: ['urgent'] }, { ...on, severities: [] }, { ...on, enabled: 'yes' }]) assert.ok(N.validate(bad, a).error);
  const F = require('../src/notify/findings');
  const base = { enabled: false, notify_updates: true, min_severity: 'high', categories: [], cooldown_hours: 12, max_per_hour: 20 };
  assert.deepStrictEqual(F.validateSettings(base, { ...F.DEFAULTS, owasp: a }).value.owasp, a, 'an older console keeps what is saved');
});

test('the Slack hand-over sends light records first, expands only what is asked for, and reports only fully read sources', () => withDb((sql) => { if (/FROM siem\.ueba_findings/.test(sql)) throw new Error('timeout'); return withDetail(sql); }, async () => {
  const N = require('../src/notify/owasp'); const sent = [];
  const out = await N.handOver(async (path, body) => { sent.push({ path, body }); return { ok: true, body: { ok: true, enabled: true, checked: body.findings.length, queued: body.findings.filter((f) => f.detail).length, need_detail: body.findings.filter((f) => !f.detail).map((f) => f.id) } }; });
  assert.strictEqual(sent.length, 2); assert.ok(!sent[0].body.findings[0].detail && !sent[0].body.readable_sources.includes('ueba') && sent[0].body.readable_sources.includes('alerts'));
  const m = sent[1].body.findings[0]; assert.deepStrictEqual([m.detail.alert_ids, m.category, m.status], [['al-1'], 'A05:2025', 'new']); assert.match(m.path, /^#\/owasp\?range=30d&finding=OWF-[0-9a-f]{20}$/);
  assert.deepStrictEqual([out.ok, out.queued, out.waiting_for_next_pass], [true, 1, 0]);
}));
