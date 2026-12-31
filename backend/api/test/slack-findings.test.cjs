'use strict';
const test = require('node:test');
const assert = require('node:assert');
const N = require('../src/notify/findings');
const M = require('../src/recommend/model');
const H = require('../src/notify/hosts');
const ch = require('../src/ch');
const collect = require('../src/recommend/collect');

test('every category has a data source, and an unreadable one is not reported as read', () => {
  assert.deepStrictEqual(Object.keys(N.SOURCE_OF).sort(), Object.keys(M.CATEGORIES).sort());
  const coverage = Object.values(N.SOURCE_OF).map((key) => ({ key, state: key === 'vulnerabilities' ? 'unavailable' : 'empty' }));
  const got = N.readableCategories(coverage);
  assert.ok(!got.includes('vulnerability')); assert.ok(got.includes('incident'));
  assert.deepStrictEqual(N.readableCategories([]), []);
});

const good = { enabled: true, notify_updates: true, min_severity: 'high', categories: ['incident'], cooldown_hours: 12, max_per_hour: 20 };
test('settings are refused, not adjusted, when out of range', () => {
  for (const bad of [{ enabled: 'yes' }, { min_severity: 'urgent' }, { categories: ['__proto__'] }, { categories: ['constructor'] }, { categories: [] }, { cooldown_hours: 0 }, { cooldown_hours: 169 }, { max_per_hour: 2.5 }, { max_per_hour: '20' }])
    assert.ok(N.validateSettings({ ...good, ...bad }, null).error, JSON.stringify(bad));
  assert.ok(N.validateSettings(null, null).error);
  assert.equal(N.validateSettings({ ...good, webhook: 'x' }, null).value.webhook, undefined);          // nothing outside the known keys is stored
});

test('the epoch changes only when notifications are switched on', () => {
  const first = N.validateSettings(good, null, 100).value; assert.equal(first.epoch, '100');
  assert.equal(N.validateSettings({ ...good, cooldown_hours: 3 }, first, 200).value.epoch, '100');
  const off = N.validateSettings({ ...good, enabled: false }, first, 300).value;
  assert.equal(N.validateSettings(good, off, 400).value.epoch, '400');
  assert.equal(N.DEFAULTS.enabled, false);
});

// a stand-in database: 40 vulnerable packages, each installed on `hostCount` hosts, every host with its own version and CVE
function fleet(hostCount, packages = 40) {
  const pk = Array.from({ length: packages }, (_, i) => 'pkg' + String(i).padStart(2, '0'));
  const ids = Array.from({ length: hostCount }, (_, i) => 'h' + String(i).padStart(2, '0'));
  const base = { cve_count: 1, max_cvss: 8, exploited: 0, distro: 1, first_at: '2026-11-25 01:00:00.000', last_at: '2026-11-25 02:00:00.000' };
  return async (sql, params) => {
    if (/GROUP BY package, scope/.test(sql)) return pk.map((p) => ({ ...base, package: p, scope: 'host', n: hostCount, cves: ['CVE-ALL'], host_count: hostCount, hosts: ids.slice(0, 30).map((h) => [h, 'name-' + h]), installed: [], fixed: [], images: [], worst: 'high', patchable: 1 }));
    if (/concat\(scope, '\|', package\) AS k/.test(sql)) return pk.filter((p) => params.keys.includes('host|' + p)).flatMap((p) => ids.map((h) => ({ ...base, k: 'host|' + p, asset_id: h, host_name: 'name-' + h, n: 1, all_cves: [`CVE-${p}-${h}`], top: [[8, `CVE-${p}-${h}`, `1.0-${h}`, `1.1-${h}`, 'high', 0]], worst_severity: 'high', versions: [`1.0-${h}`], fixes: [`1.1-${h}`] })));
    if (/FROM siem\.assets GROUP BY asset_id LIMIT 5000/.test(sql)) return ids.map((h, i) => ({ asset_id: h, hostname: 'name-' + h, kind: 'host', ips: [`10.0.0.${i + 1}`, '127.0.0.1'], seen_at: new Date().toISOString().replace('T', ' ').replace('Z', '') }));
    return /^SELECT count\(\) AS n/.test(sql) ? [{ n: 0 }] : [];
  };
}
async function withDb(db, fn) {
  const real = ch.query; const quiet = console.error; ch.query = db; console.error = () => {};
  try { collect.clearCache(); return await fn(); } finally { ch.query = real; console.error = quiet; collect.clearCache(); }
}
const built = async () => H.build(await collect.compute('7d', Date.now(), { perCategory: collect.DEEP_PER_CATEGORY, internal: true }), new Map());

test('one record per affected host, built only from that host\'s rows, beyond the 30 hosts a finding lists', () => withDb(fleet(35, 1), async () => {
  const out = await built();
  assert.equal(out.hosts.length, 35); assert.equal(new Set(out.hosts.map((h) => h.id)).size, 35); assert.deepStrictEqual(out.failed, []);
  for (const r of out.hosts) {
    assert.equal(r.id, `${r.finding_id}|${r.asset_id}`);
    const own = JSON.stringify(r); const others = out.hosts.filter((o) => o !== r).map((o) => o.asset_id);
    assert.ok(own.includes(`1.0-${r.asset_id}`)); for (const o of others) assert.ok(!own.includes(o), `${r.asset_id} mentions ${o}`);
    assert.equal(r.host.name, 'name-' + r.asset_id); assert.equal(r.host.internal_ips.length, 1); assert.equal(r.host.environment, '');
    assert.deepStrictEqual([r.network.destinations, r.network.ports, r.network.protocols, r.linked], [[], [], [], []]);
    assert.match(r.intel[0], /^Not checked: no destination or source address/); assert.match(r.success, /^Not established/); assert.match(r.baseline, /^No baseline/);
    // each gap is explained once, next to its field, and is no longer repeated in the limitations list
    assert.match(r.unknown.network, /No source or destination address, port or protocol is recorded/); assert.match(r.unknown.environment, /Not set\. An administrator sets it/); assert.match(r.unknown.ownership, /^Not applicable/);
    assert.ok(!r.limitations.some((t) => /No destination IP|Firewall decisions|No environment/.test(t)));
  }
}));

test('when the per-host rows cannot be read, the category is reported and nothing is made up from the combined finding', () => withDb(async (sql, p) => {
  if (/concat\(scope, '\|', package\) AS k/.test(sql)) throw new Error('boom');
  return fleet(2, 1)(sql, p);
}, async () => { const out = await built(); assert.deepStrictEqual(out.failed, ['vulnerability']); assert.equal(out.hosts.length, 0); }));

test('hand-over sends every host in batches and says "this category was read" only with the last one', async () => {
  const http = require('node:http'); const bodies = [];
  let format = 'host';
  const server = http.createServer((req, res) => { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { if (req.method === 'GET') return res.end(JSON.stringify({ record_format: format })); const j = JSON.parse(b); bodies.push(j); res.end(JSON.stringify({ ok: true, enabled: true, queued: 1, checked: j.findings.length })); }); });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok)); const before = process.env.AI_GATEWAY_URL; process.env.AI_GATEWAY_URL = `http://127.0.0.1:${server.address().port}`;
  try {
    const out = await withDb(fleet(20, 40), () => require('../src/routes/notify').handOver());
    assert.deepStrictEqual(bodies.map((b) => b.findings.length), [500, 300]); assert.equal(out.checked, 800); assert.equal(out.queued, 2); assert.equal(out.no_host, 0);
    assert.deepStrictEqual(bodies[0].readable_categories, []); assert.ok(bodies[1].readable_categories.includes('vulnerability'));
    format = undefined; bodies.length = 0;                  // an older AI image: nothing is handed to it
    const old = await withDb(fleet(2, 1), () => require('../src/routes/notify').handOver()); assert.equal(old.ok, false); assert.match(old.error, /deploy the new AI image/); assert.equal(bodies.length, 0);
  } finally { server.closeAllConnections(); server.close(); if (before === undefined) delete process.env.AI_GATEWAY_URL; else process.env.AI_GATEWAY_URL = before; }
});

test('network values come from one record each; an HTTP method is not a protocol; internal addresses exclude loopback', () => {
  assert.deepStrictEqual(H.endpoints([['198.51.100.1', '443', 'TCP'], ['198.51.100.2', '', 'GET'], ['not-an-ip', '99999', 'x'], ['', '', '']]),
    [{ ip: '198.51.100.1', port: '443', protocol: 'tcp' }, { ip: '198.51.100.2', port: '', protocol: '' }]);
  assert.deepStrictEqual(H.internalIps(['127.0.0.1', '172.17.0.1', '203.0.113.5', '10.1.1.1', 'fe80::1', '192.168.1.2']), ['10.1.1.1', '192.168.1.2']);
});

test('behaviour values carry units and a baseline, and a missing number reads Unknown', () => {
  const m = H.measured('failed_login_burst', { count: 40, bucket_minutes: 15 }, { expected_per_bucket: 0.4, samples: 900, active_days: 12, window_days: 14 });
  assert.equal(m.observed, '40 failed logins in 15 minutes.'); assert.match(m.baseline, /about 0\.4 expected per 15-minute period.*900 samples over 12 active days of a 14-day window/);
  const none = H.measured('failed_login_burst', {}, {}); assert.match(none.observed, /^Unknown failed logins in Unknown minutes/); assert.equal(none.count, null);
});

test('the link in a message opens a finding that ranks below the 25 the page lists', () => withDb(fleet(1, 40), async () => {
  const routes = {}; require('../src/routes/recommendations')({ get: (p, f) => { routes[p] = f; }, post: () => {} }, (perm, fn) => [fn]);
  const open = (id) => routes['/recommendations/item']({ query: { id, range: '30d' }, user: { name: 'ann', role: 'admin' } });
  const out = await built(); assert.equal(out.hosts.length, 40);
  for (const r of out.hosts) assert.strictEqual((await open(new URLSearchParams(r.path.split('?')[1]).get('id'))).id, r.finding_id);
  assert.strictEqual((await collect.get('30d')).items.filter((r) => r.category === 'vulnerability').length, 25, 'the list itself is unchanged');
  assert.strictEqual((await open('REC-00000000000000')).__status, 404);
}));

test('a vulnerability with no CVSS score says so instead of showing 0.0, and one item is not called "findings"', () => {
  const base = fleet(1, 1);
  return withDb(async (sql, params) => {
    const rows = await base(sql, params);
    return /concat\(scope, '\|', package\) AS k/.test(sql) ? rows.map((r) => ({ ...r, max_cvss: 0, top: [[0, r.top[0][1], '1.0', '1.1', 'critical', 0]] })) : rows;
  }, async () => {
    const [r] = (await built()).hosts;
    assert.match(r.severity_indicator, /no CVSS score recorded/); assert.match(r.evidence[0].text, /CVSS score not recorded/);
    assert.doesNotMatch(JSON.stringify(r), /CVSS (up to )?0\.0/); assert.equal(r.count.unit, 'open vulnerability finding on this host');
  });
});

// the reference case: eight authentication-failure alert records in one minute from the opendirectoryd log, rules sx-mac-100 and sx-mac-110, no address stored
test('counts say what they count; a roll-up rule is not an extra attempt; unknowns carry their cause; repeated evidence is one line', () => {
  const rc = H.ruleCounts([['sx-mac-110', 'sx-mac-100'], [1, 7]]);
  assert.deepStrictEqual(rc, [{ rule: 'sx-mac-100', n: 7 }, { rule: 'sx-mac-110', n: 1 }]);
  assert.deepStrictEqual(H.ruleCounts({ 'a': 2 }), [{ rule: 'a', n: 2 }]); assert.deepStrictEqual(H.ruleCounts(null), []);
  const h = { rules: ['sx-mac-100', 'sx-mac-110'], processes: [], scope: { records: 8, distinct_events: 3, no_event_records: 0, rule_counts: rc } };
  const sc = H.scopeOf(h, { category: 'incident', links: { incident_id: 'INC-1' } });
  assert.equal(sc.records, 8); assert.equal(sc.distinct_events, 3);
  const notes = sc.notes.join(' ');
  assert.match(notes, /not separate attempts; at most 7 failure lines/); assert.match(notes, /8 alert records reference 3 distinct source events/); assert.match(notes, /do not prove separate attempts/);
  assert.match(sc.grouped, /related, not that one attack caused them/);
  assert.equal(H.scopeOf(h, { category: 'detection', links: {} }).grouped, '');
  assert.match(H.networkNote(h), /opendirectoryd.*without a client address.*local or came over the network is not recorded/);
  assert.doesNotMatch(H.networkNote({ rules: ['r1'], scope: { records: 4 } }), /opendirectoryd/); assert.match(H.networkNote({ rules: ['r1'], scope: { records: 4 } }), /any of the 4 alert records/);
  assert.match(H.outcomeNote(h), /authentication FAILURE records.*neither shown nor ruled out/); assert.equal(H.outcomeNote({ rules: ['r1'] }), '');
  const lines = H.collapse([{ ts: '10:00:09', text: 'fail A' }, { ts: '10:00:08', text: 'fail A' }, { ts: '10:00:07', text: 'fail A' }, { ts: '10:00:05', text: 'other' }]);
  assert.equal(lines.length, 2); assert.match(lines[0].text, /fail A — 3 identical records in the latest 4, earliest 10:00:07/); assert.equal(lines[1].text, 'other');
});

// ---- evidence-backed firewall outcome, optional ownership lookup, threat-intel failure wording
test('firewall outcome comes only from an action word on the records; otherwise it says what telemetry is needed', () => {
  const f = H.firewallOutcome;
  assert.equal(f(['drop'], true).state, 'blocked'); assert.equal(f(['ACCEPT'], true).state, 'allowed'); assert.equal(f(['deny', 'allow'], true).state, 'mixed');
  for (const word of ['success', 'failure', 'open', '']) assert.equal(f([word], true).state, 'unknown', word);          // sign-in outcomes are not firewall actions
  const u = f([], false); assert.equal(u.state, 'unknown'); assert.match(u.needs, /firewall, IDS or flow-log/); assert.match(u.text, /none names a network address/);
  assert.doesNotMatch(f(['drop'], true).text, /compromis|succeed/);
});

test('ownership lookup: off by default, public addresses only, bounded, cached, audited, and a failure is shown as a failure', async () => {
  const O = require('../src/notify/ipowner');
  O._cache.clear();
  let calls = []; const ok = async (url) => { calls.push(url); return { ok: true, json: async () => ({ name: 'EXAMPLE-NET', handle: 'NET-1', country: 'US', startAddress: '203.0.114.0', endAddress: '203.0.114.255' }) }; };
  const off = await O.lookup(['8.8.8.8'], { env: {}, fetchFn: ok }); assert.equal(off.configured, false); assert.equal(calls.length, 0);          // nothing is sent unless configured
  const env = { NOTIFY_RDAP_URL: 'https://rdap.example/ip', NOTIFY_RDAP_MAX_PER_RUN: '2' };
  const r = await O.lookup(['10.0.0.5', '192.168.1.1', '127.0.0.1', '203.0.113.5', '::1', 'not-an-ip', '8.8.8.8', '1.1.1.1', '9.9.9.9'], { env, fetchFn: ok, now: 1e12 });
  assert.deepEqual(calls, ['https://rdap.example/ip/8.8.8.8', 'https://rdap.example/ip/1.1.1.1']); assert.deepEqual(r.skipped, ['9.9.9.9']);   // no private, documentation or invalid address; per-run cap
  assert.match(O.describe('8.8.8.8', r.results.get('8.8.8.8')), /registered to EXAMPLE-NET.*registry data from rdap\.example, looked up 2001-09-09 01:46:40 UTC.*does not show whether traffic is malicious/);
  await O.lookup(['8.8.8.8'], { env, fetchFn: ok, now: 1e12 + 1000 }); assert.equal(calls.length, 2);                                       // cached
  const slow = (url, { signal }) => new Promise((_, rej) => signal.addEventListener('abort', () => rej(Object.assign(new Error('aborted'), { name: 'AbortError' }))));
  const t = await O.lookup(['4.4.4.4'], { env: { ...env, NOTIFY_RDAP_TIMEOUT_MS: '500' }, fetchFn: slow, now: 2e12 });
  const line = O.describe('4.4.4.4', t.results.get('4.4.4.4')); assert.match(line, /FAILED \(no answer within 500 ms\)/); assert.match(line, /not a finding that the address has no owner/);
  const bad = await O.lookup(['5.5.5.5'], { env, fetchFn: async () => ({ ok: false, status: 503 }), now: 3e12 }); assert.match(O.describe('5.5.5.5', bad.results.get('5.5.5.5')), /HTTP 503/);
  assert.equal((await O.lookup(['6.6.6.6'], { env: { NOTIFY_RDAP_URL: 'not a url' }, fetchFn: ok })).configured, false);
});

test('threat intelligence: a failed feed read is "not checked", an internal address is not applicable, a listing is context', () => {
  const rec = { endpoints: [{ ip: '10.1.1.1', port: '', protocol: '' }], sources: [] };
  assert.match(H.intelLines(rec, { ok: false }, 1e12)[0], /NOT CHECKED \(lookup failed\).*not a result of "no threat"/);
  assert.match(H.intelLines({ endpoints: [], sources: [] }, { ok: true, loaded: 5 }, 1e12)[0], /nothing to look up/);
  assert.match(H.intelLines(rec, { ok: true, loaded: 5, listed: new Map(), allowed: new Set() }, 1e12)[0], /internal address.*no check applies/);
  const pub = { endpoints: [{ ip: '8.8.8.8', port: '', protocol: '' }], sources: [] };
  assert.match(H.intelLines(pub, { ok: true, loaded: 5, listed: new Map(), allowed: new Set() }, 1e12)[0], /not listed\. This does not show it is safe/);
});

// ---- agent health: the regression case (last data 2026-11-27T14:12:13.891Z) and the states of each field
test('agent health: an ISO last-seen time is kept (it used to be read as invalid and emptied the timeline)', () => {
  assert.equal(M.iso('2026-11-27T14:12:13.891Z'), '2026-11-27T14:12:13.891Z'); assert.equal(M.iso('2026-11-27 14:12:13.891'), '2026-11-27T14:12:13.891Z'); assert.equal(M.iso('1970-01-01 00:00:00.000'), '');
});

function silentRec({ criticality = '', recent = 11, heartbeat = '', attrs = new Map() } = {}) {
  const R = require('../src/recommend/rules');
  const checked = Date.parse('2026-11-28T17:59:00Z');
  const ctx = { assets: new Map([['a1', { hostname: 'Pratik_Malpote', ips: [] }]]), attributes: criticality ? new Map([['a1', { criticality }]]) : attrs, members: new Map(), ingest: { checked_ms: checked, hosts: 12, recent, newest_ms: checked - 60000, silent_hours: 24 } };
  const [rec] = R.agentHealth([{ asset_id: 'a1', hostname: 'Pratik_Malpote', seen_at: '2026-11-27T14:12:13.891Z', heartbeat_at: heartbeat, agent_version: '' }], [], ctx);
  return { rec, ctx, checked };
}

test('agent health: severity names its threshold and criticality, confidence is about the silence and not the cause', () => {
  let { rec } = silentRec();
  assert.equal(rec.severity, 'medium'); assert.match(rec.severity_basis, /more than 24 hours old.*no criticality is set.*not raised/);
  assert.equal(rec.confidence, 'high'); assert.match(rec.confidence_basis, /1 other host delivered|other hosts? delivered/); assert.match(rec.confidence_basis, /not confidence about the cause/);
  assert.equal(rec.health.last_seen_ts, '2026-11-27T14:12:13.891Z'); assert.equal(rec.health.last_heartbeat_ts, ''); assert.match(rec.health.measured_from, /neither the ingestion time nor the heartbeat time|not the ingestion time/);
  ({ rec } = silentRec({ criticality: 'critical' })); assert.equal(rec.severity, 'high'); assert.match(rec.severity_basis, /raised to high because the host's criticality is set to critical/);
  ({ rec } = silentRec({ criticality: 'low' })); assert.equal(rec.severity, 'medium'); assert.match(rec.severity_basis, /criticality is low, which does not raise it/);
  ({ rec } = silentRec({ recent: 0 })); assert.equal(rec.confidence, 'medium'); assert.match(rec.confidence_basis, /ingest path itself may be the cause/);
  assert.ok(!/compromis|decommission/i.test(rec.why.replace(/powered off.*tampering\)/, '')));
});

test('agent health record: known and missing inventory give precise states, with no attack fields', () => {
  const { rec, ctx, checked } = silentRec();
  const h = { asset_id: 'a1', hostname: 'Pratik_Malpote', health: rec.health, rec };
  const out = H.healthRecord(h, { rec, status: '', ctx, attr: {}, asset: { ips: [] }, hostname: 'Pratik_Malpote', incidentId: '', now: checked });
  assert.equal(out.layout, 'agent_health'); assert.equal(out.health.silence_s, rec.health.silence_s); assert.equal(out.health.silence_text, '1 d 3 h'); assert.equal(out.health.evaluated_ts, '2026-11-28T17:59:00.000Z');
  const need = Object.fromEntries(out.data_needed.map((x) => [x.field, x]));
  assert.equal(need.Owner.state, 'absent from the host record'); assert.match(need.Owner.action, /Hosts, the host, Attributes/);
  assert.equal(need['Expected reporting interval'].state, 'not collected'); assert.match(need['Expected reporting interval'].action, /default is 60 s/);
  assert.equal(need['Last heartbeat'].state, 'absent from the host record'); assert.equal(need['Agent version'].state, 'absent from the host record'); assert.ok(!need['Ingest path']);
  for (const k of ['network', 'firewall', 'scope', 'success', 'unknown']) assert.ok(!(k in out) || !out[k], k);
  // the attribute table unreadable is a lookup failure, not "not set"
  ctx.attrsAvailable = false;
  const bad = H.healthRecord(h, { rec, status: '', ctx, attr: {}, asset: { ips: [] }, hostname: 'x', incidentId: '', now: checked });
  assert.equal(bad.data_needed.find((x) => x.field === 'Owner').state, 'lookup failed');
  // known inventory: nothing is asked for
  ctx.attrsAvailable = true; rec.health.agent_version = '1.4.1'; rec.health.last_heartbeat_ts = '2026-11-27T14:11:50.000Z';
  const ok = H.healthRecord(h, { rec, status: '', ctx, attr: { environment: 'production', owner: 'it-ops', criticality: 'high', updated_by: 'admin', updated_ts: '2026-11-20 09:00:00.000' }, asset: { ips: ['10.0.0.7'] }, hostname: 'x', incidentId: '', now: checked });
  assert.deepStrictEqual(ok.data_needed.map((x) => x.field), ['Expected reporting interval', 'Agent status now']); assert.equal(ok.host.environment, 'production'); assert.equal(ok.host.set_by, 'admin'); assert.deepStrictEqual(ok.host.internal_ips, ['10.0.0.7']);
});

// ---- one-time announcement of findings that already existed (POST /admin/slack/announce)
test('an announcement request is validated, never adjusted', () => {
  const ok = N.validateAnnounce({ min_severity: 'critical', categories: ['vulnerability', 'vulnerability'], dry_run: true });
  assert.deepStrictEqual(ok.value, { min_severity: 'critical', categories: ['vulnerability'], limit: 20, dry_run: true });
  for (const bad of [null, {}, { min_severity: 'urgent', categories: ['vulnerability'] }, { min_severity: 'high', categories: [] }, { min_severity: 'high', categories: ['__proto__'] }, { min_severity: 'high', categories: ['vulnerability'], limit: 0 },
    { min_severity: 'high', categories: ['vulnerability'], limit: 51 }, { min_severity: 'high', categories: ['vulnerability'], limit: 2.5 }, { min_severity: 'high', categories: ['vulnerability'], limit: '5' }]) assert.ok(N.validateAnnounce(bad).error, JSON.stringify(bad));
  assert.equal(N.ANNOUNCE.max_limit, 50);
});

async function gatewayServer(answer) {
  const http = require('node:http'); const bodies = [];
  const server = http.createServer((req, res) => { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { if (req.method === 'GET') return res.end(JSON.stringify({ record_format: 'host' })); const j = JSON.parse(b); bodies.push(j); res.end(JSON.stringify(answer(j))); }); });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok)); const before = process.env.AI_GATEWAY_URL; process.env.AI_GATEWAY_URL = `http://127.0.0.1:${server.address().port}`;
  return { bodies, close: () => { server.closeAllConnections(); server.close(); if (before === undefined) delete process.env.AI_GATEWAY_URL; else process.env.AI_GATEWAY_URL = before; } };
}

test('the announcement limit is shared by all batches, and a preview collects what would be posted', async () => {
  const gw = await gatewayServer((j) => ({ ok: true, enabled: true, checked: j.findings.length, queued: 0, ...(j.announce ? { announced: Math.min(j.findings.length, j.announce.limit) } : {}), ...(j.announce && j.announce.dry_run ? { preview: j.findings.slice(0, 2).map((f) => ({ host: f.host.name })) } : {}) }));
  try {
    const notify = require('../src/routes/notify'); const ann = { min_severity: 'critical', categories: ['vulnerability'], limit: 600, dry_run: false };
    const out = await withDb(fleet(20, 40), () => notify.handOver(Date.now(), ann));
    assert.deepStrictEqual(gw.bodies.map((b) => b.announce && b.announce.limit), [600, 100], 'the second batch may announce only what is left'); assert.equal(out.announced, 600); assert.equal(out.preview, undefined);
    gw.bodies.length = 0;
    await withDb(fleet(20, 40), () => notify.handOver(Date.now(), { ...ann, limit: 500 }));
    assert.deepStrictEqual(gw.bodies.map((b) => b.announce && b.announce.limit), [500, undefined], 'nothing is left for the second batch: it carries no announcement');
    gw.bodies.length = 0;
    const pre = await withDb(fleet(20, 40), () => notify.handOver(Date.now(), { ...ann, limit: 10, dry_run: true }));
    assert.equal(pre.announced, 10); assert.ok(Array.isArray(pre.preview) && pre.preview.length >= 2 && pre.preview.length <= 25);
    gw.bodies.length = 0; await withDb(fleet(2, 1), () => notify.handOver()); assert.ok(gw.bodies.every((b) => b.announce === undefined), 'a normal hand-over never carries an announcement');
  } finally { gw.close(); }
});

test('the announce route: administrators only, confirmed unless it is a preview, refused while notifications are off, and audited', async () => {
  const gw = await gatewayServer((j) => ({ ok: true, enabled: true, checked: j.findings.length, queued: j.announce && !j.announce.dry_run ? 1 : 0, announced: j.announce ? 1 : 0, announce_held: 0, ...(j.announce && j.announce.dry_run ? { would_announce: 1, preview: [{ host: 'h' }] } : {}) }));
  const audit = require('../src/audit'); const logged = []; const realLog = audit.log; audit.log = (r, a, res, d, o) => logged.push([a, d, o]);
  try {
    const routes = {}; const perms = {}; require('../src/routes/notify')({ get: () => {}, post: (p, perm, fn) => { routes[p] = fn; perms[p] = perm; } }, (perm, fn) => [perm, fn]);
    assert.equal(perms['/admin/slack/announce'], 'admin');
    const settings = (enabled) => (sql, p) => (/slack_settings/.test(sql) ? [{ data: JSON.stringify({ ...N.DEFAULTS, enabled, epoch: 'e' }), updated_by: 'a', at: '2026-01-01 00:00:00' }] : fleet(2, 1)(sql, p));
    const call = (body) => routes['/admin/slack/announce']({ user: { name: 'ann', role: 'admin' }, body });
    const good = { min_severity: 'critical', categories: ['vulnerability'], limit: 5 };
    assert.equal((await withDb(settings(true), () => call({ ...good, limit: 0 }))).__status, 400);
    assert.match((await withDb(settings(true), () => call(good))).error, /not confirmed/);
    assert.match((await withDb(settings(false), () => call({ ...good, confirm: true }))).error, /switched off/); assert.equal(gw.bodies.length, 0, 'nothing is sent while notifications are off');
    const pre = await withDb(settings(true), () => call({ ...good, dry_run: true })); assert.equal(pre.would_announce > 0 || pre.announced > 0, true); assert.ok(logged.some(([a, d]) => a === 'notify.slack.announce' && /^preview critical\+ in vulnerability, limit 5/.test(d)));
    const real = await withDb(settings(true), () => call({ ...good, confirm: true })); assert.equal(real.ok, true); assert.ok(logged.some(([a, d, o]) => a === 'notify.slack.announce' && /^announce critical\+ in vulnerability, limit 5: \d+ queued, 0 held back/.test(d) && o === 'ok'));
  } finally { audit.log = realLog; gw.close(); }
});
