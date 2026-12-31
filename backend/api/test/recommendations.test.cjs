'use strict';
// Recommendations (src/recommend, src/routes/recommendations.js): rules, blast radius, missing data, status history and the guarded response request.
const test = require('node:test');
const assert = require('node:assert');
const M = require('../src/recommend/model');
const R = require('../src/recommend/rules');
const { blastRadius } = require('../src/recommend/blast');
const AI = require('../src/recommend/aievidence');
const store = require('../src/recommend/store');
const collect = require('../src/recommend/collect');
const ch = require('../src/ch');

const ctx = (extra = {}) => ({ range: '7d', members: new Map(), attributes: new Map(), assets: new Map([['a1', { asset_id: 'a1', hostname: 'web-01', ips: ['10.0.0.1'] }], ['a2', { asset_id: 'a2', hostname: 'db-01', ips: ['10.0.0.2'] }], ['a3', { asset_id: 'a3', hostname: 'jump-01', ips: [] }], ['a4', { asset_id: 'a4', hostname: 'other-01', ips: [] }]]), ...extra });
const links = (over = {}) => ({ userHosts: new Map(), srcHosts: new Map(), connections: [], ipOwner: new Map([['10.0.0.1', 'a1'], ['10.0.0.2', 'a2']]), listeners: new Map(), snapshots: new Set(['a1']), failed: {}, ...over });
const authRow = { asset_id: 'a1', hostname: 'web-01', n: 24, max_level: 10, first_at: '2026-11-25 09:00:00.000', last_at: '2026-11-25 10:00:00.000', users: ['carol', 'root'], srcs: ['198.51.100.23', '10.0.0.9'], rules: ['r1'] };
const auth = (c = ctx()) => R.authentication([authRow], c, new Map([['a1', [{ alert_id: 'al-1', ts: '2026-11-25 10:00:00.000', rule_id: 'r1', level: 10, description: 'failures password=hunter2', hostname: 'web-01', asset_id: 'a1' }]]]))[0];

test('a rule states what the records show and what they do not; estimates are separate', () => {
  const r = auth();
  assert.strictEqual(r.kind, 'confirmed'); assert.match(r.confirmed[0], /24 credential-access alerts on web-01/); assert.match(r.notConfirmed[0], /guessed or any sign-in by an attacker succeeded/);
  assert.ok(r.impact.potential.every((p) => p.basis)); assert.ok(r.severity_basis && r.confidence_basis && r.remediation.length >= 3);
  assert.strictEqual(r.evidence[0].href, '#/event?index=alerts&id=al-1'); assert.ok(!r.evidence[0].label.includes('hunter2'), 'credentials are masked');
  assert.strictEqual(r.id, auth().id, 'the id is stable');
  assert.strictEqual(R.authentication([{ ...authRow, n: 2, max_level: 5 }], ctx(), new Map()).length, 0, 'too little evidence makes no recommendation');
  assert.strictEqual(R.behaviour([{ finding_id: 'f', title: 't', reason: 'r', severity: 'high', confidence: 'low', evidence_ids: [] }], ctx())[0].kind, 'unconfirmed');
});
test('actions are offered only for targets in the evidence; private addresses and system accounts are never offered', () => {
  assert.deepStrictEqual(auth().actions.map((a) => a.action + ':' + a.target), ['collect_forensics:a1', 'block_ip:198.51.100.23', 'disable_account:carol']);
});
test('blast radius: potential hosts need an observed link and say why; shared accounts never link hosts', () => {
  const b = blastRadius(auth(), ctx(), links({
    userHosts: new Map([['carol', [{ asset_id: 'a1', n: 30 }, { asset_id: 'a2', n: 2 }]], ['root', [{ asset_id: 'a4', n: 99 }]]]), srcHosts: new Map([['198.51.100.23', [{ asset_id: 'a3', n: 1 }]]]),
    connections: [{ asset_id: 'a1', remote_ip: '10.0.0.2', remote_port: 5432, process: 'node' }], listeners: new Map([['a1', [{ port: 443, proto: 'tcp', service: 'HTTPS', exposed: true }, { port: 5000, proto: 'tcp', service: 'dev', exposed: false }]], ['a4', [{ port: 22, proto: 'tcp', service: 'SSH', exposed: true }]]]) }));
  assert.deepStrictEqual(b.known.hosts.map((h) => h.id), ['a1']);
  assert.deepStrictEqual(b.potential.hosts.map((h) => h.id).sort(), ['a2', 'a3'], 'a4 is only linked by root, so it is not listed');
  assert.strictEqual(b.potential.hosts.find((h) => h.id === 'a2').why.length, 2); assert.ok(b.potential.hosts.every((h) => h.why.length));
  assert.deepStrictEqual(b.potential.services.map((s) => s.name), ['HTTPS (443/tcp) on web-01'], 'only exposed services on KNOWN hosts');
  assert.ok(b.relationships.some((r) => r.type === 'network connection'));
  assert.strictEqual(b.counts.known_hosts, 1); assert.strictEqual(b.counts.potential_hosts, 2); assert.strictEqual(b.scope, 'partial');
  assert.ok(b.unknown.some((u) => /Shared or system accounts \(root\)/.test(u))); assert.ok(b.unknown.some((u) => /does not collect a map/.test(u)));
});
test('blast radius: unknown scope and failed checks are stated, never read as "nothing else"', () => {
  const none = M.newRec('response', 'x', { title: 't' });
  const b = blastRadius(none, ctx(), links({ failed: { connections: 'the data store returned an error' } }));
  assert.strictEqual(b.scope, 'unknown'); assert.match(b.unknown[0], /number of affected hosts is unknown/); assert.ok(b.unknown.some((u) => /Could not check network connections/.test(u)));
  assert.ok(blastRadius(auth(), ctx(), links({ snapshots: new Set() })).unknown.some((u) => /No recent network connection snapshot for web-01/.test(u)));
});
test('what the model receives is only the page content; an answer naming another real host is removed', () => {
  const rec = auth(); const blast = blastRadius(rec, ctx(), links());
  const full = { ...rec, blast, impact: { confirmed: rec.confirmed, potential: [] }, time_range: 'Selected range: last 7d' };
  const ev = AI.buildEvidence(full);
  assert.ok(ev.text.length <= AI.MAX_CHARS && ev.refs.length && !ev.text.includes('other-01') && !ev.text.includes('hunter2'));
  const out = AI.dropForeignHosts({ summary: 'web-01 only', uncertainty: '', hypotheses: [{ text: 'It may reach other-01.', refs: ['E1'] }, { text: 'It may be a script on web-01.', refs: ['E1'] }], potential_impact: [], checks: ['Look at OTHER-01.'] }, ['web-01', 'db-01', 'other-01'], ev.text);
  assert.deepStrictEqual(out.value.hypotheses.map((x) => x.text), ['It may be a script on web-01.']); assert.deepStrictEqual(out.value.checks, []); assert.strictEqual(out.dropped.length, 2);
});
test('new evidence after a decision is pointed out; nothing changes the status by itself', () => {
  const rec = { ...auth(), blast: { known: { hosts: [{ id: 'a1', name: 'web-01' }], users: [{ id: 'carol', name: 'carol' }] } } };
  const snap = store.snapshotOf(rec);
  assert.deepStrictEqual(store.newSince(rec, { status: 'resolved', snapshot: snap }), []);
  const grown = { ...rec, severity: 'critical', last_ts: '2026-12-01T00:00:00.000Z', blast: { known: { hosts: [...rec.blast.known.hosts, { id: 'a2', name: 'db-01' }], users: rec.blast.known.users } } };
  assert.strictEqual(store.newSince(grown, { status: 'resolved', snapshot: snap }).length, 3);
  assert.deepStrictEqual(store.newSince(grown, { status: 'in_progress', snapshot: snap }), []);
});

function fakeDb(overrides = {}) {
  const seen = []; const inserted = []; const real = { query: ch.query, insert: ch.insert };
  ch.query = async (sql, params) => { seen.push({ sql, params }); for (const [p, v] of Object.entries(overrides)) if (new RegExp(p, 's').test(sql)) { if (v instanceof Error) throw v; return v; } return /^SELECT count\(\) AS n/.test(sql) ? [{ n: 0 }] : []; };
  ch.insert = async (table, rows) => { if (overrides['insert ' + table] instanceof Error) throw overrides['insert ' + table]; inserted.push({ table, rows }); };
  return { seen, inserted, restore: () => Object.assign(ch, real) };
}
const FOUND = {
  'FROM siem\\.assets GROUP BY asset_id LIMIT 5000': [{ asset_id: 'a1', hostname: 'web-01', kind: 'host', ips: [], seen_at: '2026-11-25 10:00:00.000' }],
  "has\\(a\\.mitre_tactics, 'credential-access'\\) GROUP BY a\\.asset_id": [authRow],
};
test('collection: a source that cannot be read is "unavailable" (not empty), the rest still works, and every query must fail rather than truncate', async () => {
  const db = fakeDb({ ...FOUND, 'FROM \\(SELECT \\* FROM siem\\.incidents': new Error('Code: 60. UNKNOWN_TABLE siem.incidents does not exist') });
  let d; try { d = await collect.compute('7d', Date.parse('2026-11-25T11:00:00Z')); } finally { db.restore(); }
  const cov = Object.fromEntries(d.coverage.map((c) => [c.key, c]));
  assert.strictEqual(cov.incidents.state, 'unavailable'); assert.match(cov.incidents.detail, /migration/); assert.strictEqual(cov.integrity.state, 'empty'); assert.strictEqual(cov.dependencies.state, 'empty');
  assert.ok(d.items.some((i) => i.category === 'authentication'));
  for (const q of db.seen.filter((x) => !/siem\.connections AS c\s+INNER JOIN \(SELECT asset_id, argMax\(snapshot_id, ts\) AS snapshot_id FROM siem\.connections WHERE ts > now\(\) - INTERVAL 24 HOUR GROUP BY asset_id\) AS s ON c\.asset_id = s\.asset_id AND c\.snapshot_id = s\.snapshot_id\s+LEFT JOIN|port_policy|asset_attributes/.test(x.sql))) {
    assert.match(q.sql, /read_overflow_mode = 'throw'/, q.sql.slice(0, 80)); for (const n of q.sql.matchAll(/\{(\w+):/g)) assert.ok(q.params && n[1] in q.params, `${n[1]} missing: ${q.sql.slice(0, 90)}`);
    if (!q.sql.startsWith('WITH')) assert.doesNotMatch(q.sql, /(max|min|count|any|argMax)\([^;]{0,80}?\) AS (level|ts|severity|asset_id|status_ts)\b(?=[^;]*WHERE[^;]*\b\2\b)/i);
  }
  assert.strictEqual(collect.windowOf('constructor').range, '7d');
});

test('routes: permissions, review rules, offered targets only, audit entry; no table means no status but still a list', async () => {
  const routes = {}; require('../src/routes/recommendations')({ get: (p, ...f) => { routes['GET ' + p] = f; }, post: (p, ...f) => { routes['POST ' + p] = f; } }, (perm, fn) => [perm, fn]);
  assert.deepStrictEqual(Object.entries(routes).map(([k, v]) => `${k} ${v[0]}`), ['GET /recommendations read', 'GET /recommendations/item read', 'POST /recommendations/status triage', 'POST /recommendations/analyze ai', 'GET /recommendations/ai-job read', 'POST /recommendations/response respond']);
  const call = (m, p, body, query = {}) => routes[`${m} ${p}`][1]({ body, query, user: { name: 'ann', role: 'admin' }, id: 'r', ip: '' }, {});
  collect.clearCache();
  let db = fakeDb({ ...FOUND, 'FROM siem\\.assets WHERE asset_id = \\{id:String\\}': [{ asset_id: 'a1', hostname: 'web-01', kind: 'host' }] });
  try {
    const list = await call('GET', '/recommendations'); const item = list.items.find((i) => i.category === 'authentication'); const base = { id: item.id, range: '7d' };
    assert.strictEqual(item.status, 'new');
    assert.strictEqual((await call('POST', '/recommendations/status', { ...base, status: 'resolved', note: 'done now' })).__status, 400, 'not confirmed');
    assert.strictEqual((await call('POST', '/recommendations/status', { ...base, status: 'resolved', confirm: true })).__status, 400, 'no note');
    assert.deepStrictEqual(await call('POST', '/recommendations/status', { ...base, status: 'in_progress', confirm: true }), { ok: true, status: 'in_progress' });
    assert.strictEqual(db.inserted.find((x) => x.table === 'recommendation_actions').rows[0].new_status, 'in_progress');
    const reason = 'failures from this address';
    assert.strictEqual((await call('POST', '/recommendations/response', { ...base, action: 'block_ip', target: '8.8.8.8', reason, confirm: '8.8.8.8' })).__status, 400, 'target not in the evidence');
    assert.strictEqual((await call('POST', '/recommendations/response', { ...base, action: 'block_ip', target: '198.51.100.23', reason, confirm: 'nope' })).__status, 400, 'not typed');
    assert.ok(!db.inserted.some((x) => x.table === 'response_actions'), 'nothing recorded before confirmation');
    const made = await call('POST', '/recommendations/response', { ...base, action: 'block_ip', target: '198.51.100.23', reason, confirm: '198.51.100.23' });
    assert.strictEqual(made.status, 'requested', 'high impact waits for a second person'); assert.strictEqual(db.inserted.filter((x) => x.table === 'response_actions').length, 1);
    assert.ok(db.inserted.some((x) => x.table === 'recommendation_actions' && x.rows[0].action === 'response_request'));
  } finally { db.restore(); }
  collect.clearCache();
  db = fakeDb({ ...FOUND, 'siem\\.recommendation_actions': new Error('Code: 60. UNKNOWN_TABLE'), 'insert recommendation_actions': new Error('Code: 60. UNKNOWN_TABLE') });
  try {
    const list = await call('GET', '/recommendations'); assert.ok(list.items.length && !list.status_store.available); assert.match(list.status_store.reason, /migration 024/);
    const r = await call('POST', '/recommendations/status', { id: list.items[0].id, range: '7d', status: 'in_progress', confirm: true }); assert.strictEqual(r.__status, 503);
  } finally { db.restore(); collect.clearCache(); }
});

test('AI job: running until an outcome is recorded; a request with no outcome is not "running" forever', () => {
  const { jobOf } = require('../src/routes/recommendations');
  const at = '2026-11-25T10:00:00.000Z'; const now = Date.parse(at); const asked = { action: 'ai_requested', user: 'ann', ts: at, data: { job_id: 'j2' } };
  assert.strictEqual(jobOf([]), null);
  assert.strictEqual(jobOf([asked, { action: 'ai_analysis', data: { job_id: 'j1' } }], now + 1000).state, 'running', 'an older answer does not finish a newer request');
  assert.strictEqual(jobOf([{ action: 'ai_analysis', data: { job_id: 'j2' } }, asked], now + 1000).state, 'done');
  const failed = jobOf([{ action: 'ai_failed', data: { job_id: 'j2', kind: 'timeout' } }, asked], now + 1000); assert.strictEqual(failed.state, 'failed'); assert.match(failed.error, /did not answer/);
  assert.strictEqual(jobOf([asked], now + 12 * 60000).kind, 'lost');
});
// a stand-in AI service on a real port: the route's own HTTP client is what is tested
async function standInGateway(answer) {
  const http = require('node:http'); const before = process.env.AI_GATEWAY_URL;
  const server = http.createServer((q, r) => { q.resume(); q.on('end', async () => { const [status, body] = await answer(q.url); r.writeHead(status); r.end(typeof body === 'string' ? body : JSON.stringify(body)); }); });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  const url = `http://127.0.0.1:${server.address().port}`; process.env.AI_GATEWAY_URL = url;
  return { url, close: () => { server.closeAllConnections(); server.close(); if (before === undefined) delete process.env.AI_GATEWAY_URL; else process.env.AI_GATEWAY_URL = before; } };
}
const until = async (done) => { for (let i = 0; i < 400 && !done(); i++) await new Promise((ok) => setTimeout(ok, 5)); assert.ok(done(), 'timed out waiting'); };
const GOOD_REPLY = { status: 'ok', model: 'qwen2.5:3b', model_digest: '357c53fb659c5076', duration_ms: 90000, dropped: [], result: { summary: '', uncertainty: '', hypotheses: [{ text: 'This may be a stored old password.', refs: ['E1'] }], potential_impact: [], checks: [] } };

test('analyze answers at once and records the outcome later', async () => {
  const routes = {}; require('../src/routes/recommendations')({ get: (p, ...f) => { routes['GET ' + p] = f; }, post: (p, ...f) => { routes['POST ' + p] = f; } }, (perm, fn) => [perm, fn]);
  const call = (m, p, body, query = {}) => routes[`${m} ${p}`][1]({ body, query, user: { name: 'ann', role: 'admin' }, id: 'r', ip: '' }, {});
  collect.clearCache(); const db = fakeDb(FOUND); let release; let calls = 0;
  const gw = await standInGateway(async (path) => { calls++; assert.strictEqual(path, '/v1/recommendation'); await new Promise((ok) => { release = ok; }); return [200, GOOD_REPLY]; });
  try {
    const item = (await call('GET', '/recommendations')).items.find((i) => i.category === 'authentication');
    const started = await call('POST', '/recommendations/analyze', { id: item.id, range: '7d' });
    assert.strictEqual(started.status, 'running'); assert.ok(started.job_id);
    const actions = () => db.inserted.filter((x) => x.table === 'recommendation_actions').map((x) => x.rows[0].action);
    assert.deepStrictEqual(actions(), ['ai_requested'], 'nothing else until the model answers');
    await until(() => release); release(); await until(() => actions().length === 2);
    assert.deepStrictEqual(actions(), ['ai_requested', 'ai_analysis']); assert.strictEqual(calls, 1);
    const saved = JSON.parse(db.inserted.find((x) => x.rows[0].action === 'ai_analysis').rows[0].data);
    assert.strictEqual(saved.job_id, started.job_id); assert.strictEqual(saved.model_digest, '357c53fb659c5076');
  } finally { gw.close(); db.restore(); collect.clearCache(); }
});

test('each AI failure has its own message; only an administrator sees the technical reason; the rule-based recommendation is untouched', async () => {
  const routes = {}; require('../src/routes/recommendations')({ get: (p, ...f) => { routes['GET ' + p] = f; }, post: (p, ...f) => { routes['POST ' + p] = f; } }, (perm, fn) => [perm, fn]);
  const call = (m, p, body, role = 'admin', query = {}) => routes[`${m} ${p}`][1]({ body, query, user: { name: 'ann', role }, id: 'r', ip: '' }, {});
  let reply; const gw = await standInGateway(async () => reply);
  const cases = [
    [[502, { status: 'error', kind: 'offline', error: 'Ollama is not reachable: refused ollama:11434' }], 'offline', /^Model server offline/],
    [[502, { status: 'error', kind: 'model_missing', error: 'model qwen2.5:3b is not installed' }], 'model_missing', /^Model missing/],
    [[502, { status: 'error', kind: 'request_failed', error: 'Ollama answered HTTP 500: out of memory' }], 'request_failed', /^Request failed/],
    [[504, { status: 'error', kind: 'timeout', error: 'slow' }], 'timeout', /did not answer in time/],
    [[502, { status: 'error', kind: 'paused', error: 'skipped' }], 'paused', /paused/],
    [[401, { detail: 'service token required' }], 'unauthorized', /AI_SERVICE_TOKEN/],
    [[400, { detail: 'evidence (text within AI_MAX_CONTEXT_CHARS) and refs (list) are required' }], 'rejected', /did not accept the request/],
    [[500, 'Internal Server Error'], 'rejected', /did not accept the request/],
    [[404, { detail: 'Not Found' }], 'old_service', /deploy the new AI image/],
    [[502, { status: 'error', kind: 'model', error: 'from an older ai image' }], 'model', /did not say why/],
  ];
  const quiet = console.error; console.error = () => {};
  try {
    for (const [answer, kind, message] of cases) {
      collect.clearCache(); const db = fakeDb({ ...FOUND, 'FROM siem\\.recommendation_actions': new Error('Code: 60. UNKNOWN_TABLE') });      // no history table: the outcome comes back on the same request
      try {
        reply = answer;
        const before = (await call('GET', '/recommendations')).items.find((i) => i.category === 'authentication');
        const out = await call('POST', '/recommendations/analyze', { id: before.id, range: '7d' });
        assert.strictEqual(out.kind, kind, JSON.stringify(out)); assert.match(out.error, message); assert.match(out.error, /Technical detail: /);
        const analyst = await call('POST', '/recommendations/analyze', { id: before.id, range: '7d' }, 'analyst');
        assert.match(analyst.error, message); assert.doesNotMatch(analyst.error, /Technical detail|ollama:11434/);
        const after = (await call('GET', '/recommendations')).items.find((i) => i.id === before.id);
        assert.deepStrictEqual([after.severity, after.status, after.counts, after.title], [before.severity, before.status, before.counts, before.title]);
        assert.ok(!db.inserted.some((x) => x.table === 'response_actions'));
      } finally { db.restore(); }
    }
    collect.clearCache(); const db = fakeDb({ ...FOUND, 'FROM siem\\.recommendation_actions': new Error('Code: 60. UNKNOWN_TABLE') });
    try {
      gw.close(); process.env.AI_GATEWAY_URL = gw.url;              // nothing listens there any more
      const item = (await call('GET', '/recommendations')).items.find((i) => i.category === 'authentication');
      const out = await call('POST', '/recommendations/analyze', { id: item.id, range: '7d' });
      assert.strictEqual(out.kind, 'unreachable'); assert.match(out.error, /AI service .* could not be reached/); assert.match(out.error, /ECONNREFUSED/);
    } finally { delete process.env.AI_GATEWAY_URL; db.restore(); }
  } finally { gw.close(); console.error = quiet; collect.clearCache(); }
});

test('a stored failure keeps its reason, and the history hides it from non-administrators', async () => {
  const routes = {}; require('../src/routes/recommendations')({ get: (p, ...f) => { routes['GET ' + p] = f; }, post: () => {} }, (perm, fn) => [perm, fn]);
  const stored = [{ event_id: 'x', at: new Date().toISOString().replace('T', ' ').replace('Z', ''), user: 'ann', role: 'admin', action: 'ai_failed', new_status: '', note: '', data: JSON.stringify({ job_id: 'j', kind: 'offline', detail: 'refused ollama:11434' }) }];
  stored.push({ ...stored[0], event_id: 'y', action: 'ai_requested', data: JSON.stringify({ job_id: 'j' }) });
  const db = fakeDb({ 'FROM siem\\.recommendation_actions WHERE rec_id': stored, "new_status != ''": [] });
  try {
    const job = async (role) => (await routes['GET /recommendations/ai-job'][1]({ query: { id: 'REC-0123456789abcd' }, user: { name: 'u', role } }, {})).job;
    assert.match((await job('admin')).error, /^Model server offline.*Technical detail: refused ollama:11434/);
    const other = await job('analyst'); assert.match(other.error, /^Model server offline/); assert.doesNotMatch(JSON.stringify(other), /ollama:11434/);
    const item = await routes['GET /recommendations/item'][1]({ query: { id: 'REC-0123456789abcd', range: '7d' }, user: { name: 'u', role: 'viewer' } }, {});
    assert.strictEqual(item.history.length, 2); assert.doesNotMatch(JSON.stringify(item.history), /ollama:11434/);
  } finally { db.restore(); collect.clearCache(); }
});

test('evidence with many long names is shortened to what the AI service accepts, and says so', () => {
  const many = (n, p) => Array.from({ length: n }, (_, i) => ({ id: p + i, name: `${p}-${i}-` + 'x'.repeat(110), why: ['Named in the alerts'] }));
  const rec = { category_label: 'Open incident', title: 't', severity: 'high', severity_basis: 's', confidence: 'low', time_range: 'r', first_ts: '', last_ts: '', issue: 'i'.repeat(400), notConfirmed: ['n'.repeat(200)], evidence: [], impact: { confirmed: ['c'] },
    blast: { known: { hosts: many(15, 'host'), users: many(10, 'user'), sources: many(10, 'src'), services: many(10, 'svc'), assets: many(10, 'asset') }, potential: { hosts: many(10, 'pot') }, unknown: Array(6).fill('u'.repeat(230)) } };
  const e = AI.buildEvidence(rec);
  assert.ok(e.text.length <= AI.MAX_CHARS, String(e.text.length)); assert.match(JSON.parse(e.text).shortened, /not.*complete/i); assert.ok(e.refs.length);
});

test('a vulnerability with no CVSS score says so; a real score is still shown', () => {
  const row = { package: 'certifi', scope: 'host', n: 1, cve_count: 1, cves: ['GHSA-x'], host_count: 1, hosts: [['a1', 'web-01']], installed: ['1'], fixed: ['2'], images: [], max_cvss: 0, worst: 'critical', exploited: 0, patchable: 1, distro: 0, first_at: '', last_at: '' };
  const basis = (max_cvss) => R.vulnerabilities([{ ...row, max_cvss }], ctx())[0].severity_basis;
  assert.strictEqual(basis(0), 'Worst open finding is critical (no CVSS score recorded).'); assert.strictEqual(basis(9.8), 'Worst open finding is critical (CVSS up to 9.8).');
});
